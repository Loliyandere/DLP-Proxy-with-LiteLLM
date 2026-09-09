"""
dlp_service/app.py
------------------
DLP Service — a FastAPI process (port 8000) that wraps the EXISTING dlp/*
detection engine behind a single HTTP endpoint.

    POST /scan
        request:  { "text": str|null,
                    "files": [{"filename": str, "content_b64": str, "mime": str}],
                    "context": { "source": "chat"|"files", "host": str, ... } }
        response: { "verdict": "allow"|"redact"|"block",
                    "redacted_text": str|null,
                    "findings": [...],
                    "pii_types": {ENTITY: count},
                    "infected_files": [...],
                    "event_id": str|null }

ALL the intelligence lives here.  The LiteLLM guardrail hook and the gateway
front door are thin: they POST to /scan and obey the verdict.  This keeps the
gateway and the DLP brain in SEPARATE processes (talking over HTTP), exactly as
required.

Detection behaviour is UNCHANGED from the original mitmproxy addon:
  - text          → DLPEngine.redact (FlashText + Presidio, full entity set)
  - file bytes    → confidential hash/fingerprint pre-check, then
                    DLPEngine.scan_file_content (restricted entity set)
  - verdict        → rule_engine (block > redact > log); any file detection blocks
  - audit          → audit_logger (privacy-preserving, no raw PII)
  - alert          → alerter (Telegram, debounced)

Bind 0.0.0.0:8000 — note this is a demo loosening so the LiteLLM process (and,
across machines, the gateway) can reach it.  In production keep the DLP Service
on localhost / a private network and reach it over a tunnel or service mesh.
"""

import asyncio
import base64
import binascii
import logging
import os
from typing import Dict, List, Optional

from fastapi import BackgroundTasks, FastAPI
from pydantic import BaseModel

from dlp.dlp_engine import DLPEngine
from dlp.file_extractor import extract_text
from dlp.rule_engine import rule_engine
from dlp.audit_logger import audit_logger
from dlp.alerter import send_alert
from dlp.confidential_scan import (
    empty_stats,
    has_detection,
    merge_stats,
    scan_confidential_fingerprint,
    scan_confidential_hash,
)
from dlp.ocr_engine import warmup as ocr_warmup

logger = logging.getLogger("ai_dlp_proxy.dlp_service")

HOST = os.getenv("DLP_SERVICE_HOST", "0.0.0.0")
PORT = int(os.getenv("DLP_SERVICE_PORT", "8000"))

# Built once at import — loads Presidio + spaCy + VN recognizers (a few seconds).
engine = DLPEngine()

app = FastAPI(title="AI DLP Service", docs_url=None, redoc_url=None)


@app.on_event("startup")
async def _warm_ocr() -> None:
    """
    Nạp trước EasyOCR Reader ngay khi service start (chạy trong thread pool để
    không chặn event loop / việc bind cổng). Nhờ vậy request ẢNH đầu tiên không
    phải gánh ~vài giây cold-start, tránh vượt timeout của gateway (fail-closed).
    """
    asyncio.create_task(asyncio.to_thread(ocr_warmup))


# ── Request / response models ───────────────────────────────────────────────────

class ScanFile(BaseModel):
    filename: str = "upload.bin"
    content_b64: str = ""
    mime: str = ""


class ScanContext(BaseModel):
    source: str = "unknown"        # "chat" | "files" | ...
    host: str = "gateway"
    path: str = "/scan"
    method: str = "POST"
    user_agent: str = ""
    client_ip: str = ""
    model: str = ""


class ScanRequest(BaseModel):
    text: Optional[str] = None
    files: List[ScanFile] = []
    context: ScanContext = ScanContext()


# ── Helpers ─────────────────────────────────────────────────────────────────────

def _decode_b64(content_b64: str) -> Optional[bytes]:
    """Decode base64 (tolerating an optional data: URL prefix). None on failure."""
    if not content_b64:
        return None
    data = content_b64
    if data.startswith("data:") and ";base64," in data:
        data = data.split(";base64,", 1)[1]
    try:
        return base64.b64decode(data, validate=False)
    except (binascii.Error, ValueError):
        return None


def _sanitize_findings(stats: Dict) -> List[Dict]:
    """Match metadata only — never the raw matched value (privacy-preserving)."""
    out: List[Dict] = []
    for m in stats.get("matches", []):
        out.append({
            "type":   m.get("type", "UNKNOWN"),
            "method": m.get("method", "unknown"),
            "score":  round(float(m.get("score", 0.0)), 4),
        })
    return out


async def _scan_one_file(f: ScanFile) -> Dict:
    """
    Scan a single file's bytes.  Returns a stats dict (possibly empty).

    Confidential layer first (exact hash → fingerprint containment); on a match
    we return its block-stats and skip the generic content scan.  Otherwise we
    extract text and run the restricted-entity content scan.
    """
    raw = _decode_b64(f.content_b64)
    if not raw:
        logger.warning(f"[DLP] Could not decode file '{f.filename}' — skipped")
        return empty_stats()

    filename = f.filename or "upload.bin"

    # 1. Confidential exact-hash pre-check (no text needed; image-PDF safety net).
    conf = scan_confidential_hash(raw, filename)
    if conf is not None:
        return conf

    # 2. Extract text ONCE (may run OCR — nặng, vài giây) on a worker thread, then
    #    reuse it for BOTH the fingerprint check and the content scan.  (Trước đây
    #    ảnh bị OCR HAI LẦN: một lần trong confidential, một lần ở đây → 2× độ trễ.)
    result = await asyncio.to_thread(extract_text, raw, filename)
    if result is None:
        logger.info(f"[DLP] File '{filename}' — unsupported/empty, skip")
        return empty_stats()

    # 3. Confidential fingerprint containment (reuses the extracted text).
    conf = await scan_confidential_fingerprint(result.text, filename)
    if conf is not None:
        return conf

    # 4. Restricted-entity content scan (reuses the extracted text).
    stats = await engine.scan_file_content(result.text)
    if has_detection(stats):
        # Record which file tripped, for audit/forensics (no raw content).
        stats["infected_files"] = [{
            "filename":  filename,
            "file_type": result.file_type,
            "pii_types": dict(stats["pii_types"]),
        }]
        logger.warning(f"[DLP] Sensitive content in '{filename}': {stats['pii_types']}")
    return stats


# ── Endpoints ───────────────────────────────────────────────────────────────────

@app.get("/health")
def health() -> Dict:
    return {
        "status": "ok",
        "service": "ai-dlp-service",
        "presidio": engine.analyzer is not None,
    }


@app.post("/scan")
async def scan(req: ScanRequest, background: BackgroundTasks) -> Dict:
    """
    Single entry point used by both the chat guardrail and the file front door.

    Verdict policy (preserves the original addon behaviour):
      - ANY detection inside a FILE  → block (a binary cannot be safely redacted
        mid-flight; this matches the addon's upload-blocking path).
      - TEXT detection               → rule_engine action (block | redact | log).
      - nothing detected             → allow (and nothing is logged).
    """
    ctx = req.context

    # 1. Text → full redact engine.
    redacted_text: Optional[str] = None
    text_stats = empty_stats()
    infected_files: List[Dict] = []
    any_text_confidential = False
    if req.text:
        redacted_text, text_stats = await engine.redact(req.text)
        # Confidential document fingerprint on the pasted prompt text. Copy-pasting
        # the BODY of an enrolled confidential doc bypasses the file front door
        # entirely, so the containment check has to run on prompt text too. (Hash is
        # pointless here — the user pastes text, not the original file bytes.)
        #
        # A fingerprint hit means the WHOLE pasted body is the sensitive document,
        # not a localized span — its match carries no redactable range (start==end).
        # So we force a block, exactly like any_file_detection, rather than routing
        # through the redact rule (which would leave the document text untouched).
        conf = await scan_confidential_fingerprint(req.text, "<prompt-text>")
        if conf is not None:
            any_text_confidential = True
            merge_stats(text_stats, conf)
            infected_files.extend(conf.get("infected_files", []))

    # 2. Files → confidential pre-check + restricted content scan.
    file_stats = empty_stats()
    any_file_detection = False
    for f in req.files:
        fstats = await _scan_one_file(f)
        if has_detection(fstats):
            any_file_detection = True
            infected_files.extend(fstats.get("infected_files", []))
        merge_stats(file_stats, fstats)

    # 3. Combined stats for audit / alert.
    total_stats = empty_stats()
    merge_stats(total_stats, text_stats)
    merge_stats(total_stats, file_stats)
    if infected_files:
        total_stats["infected_files"] = infected_files

    # 4. Verdict.
    if any_file_detection or any_text_confidential:
        verdict = "block"
        audit_action: Optional[str] = "block"
        redacted_text = None
    elif has_detection(text_stats):
        action = rule_engine.get_effective_action(text_stats)
        audit_action = action
        if action == "block":
            verdict = "block"
            redacted_text = None
        elif action == "redact":
            verdict = "redact"
        else:  # "log"
            verdict = "allow"
            redacted_text = None
    else:
        verdict = "allow"
        audit_action = None
        redacted_text = None

    # 5. Audit + alert — only when something was actually detected, mirroring the
    #    addon (clean requests are never logged).
    event_id: Optional[str] = None
    if audit_action is not None and has_detection(total_stats):
        extra: Dict = {"source": ctx.source}
        if infected_files:
            extra["infected_files"] = infected_files
        event = audit_logger.log_event(
            action=audit_action,
            host=ctx.host,
            path=ctx.path,
            method=ctx.method,
            stats=total_stats,
            user_agent=ctx.user_agent,
            client_ip=ctx.client_ip,
            extra=extra,
        )
        event_id = event.get("event_id")
        if rule_engine.needs_alert(total_stats):
            background.add_task(send_alert, {**event, "action": audit_action})
        logger.info(
            f"[DLP] verdict={verdict} action={audit_action} "
            f"entities={list(total_stats['pii_types'].keys())} source={ctx.source}"
        )

    return {
        "verdict": verdict,
        "redacted_text": redacted_text,
        "findings": _sanitize_findings(total_stats),
        "pii_types": total_stats.get("pii_types", {}),
        "infected_files": infected_files,
        "total_hits": (
            total_stats.get("static_replacements", 0)
            + total_stats.get("ml_replacements", 0)
        ),
        "event_id": event_id,
    }


# TODO (out of scope, left intentionally): a POST /scan-response variant to scan
# the MODEL's reply (data-leak-in-output / jailbreak-exfil). The detection engine
# already supports it via engine.redact(); only the wiring is missing.


def main() -> None:
    import uvicorn
    uvicorn.run(app, host=HOST, port=PORT)


if __name__ == "__main__":
    main()
