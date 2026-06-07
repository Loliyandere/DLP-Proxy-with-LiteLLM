"""
litellm_hooks/dlp_guardrail.py
------------------------------
A THIN custom guardrail for the LiteLLM proxy.

It contains NO DLP logic of its own.  On every inbound chat/completion request it:
  1. gathers the user-supplied text (and any base64-embedded file) from `data`,
  2. POSTs it to the DLP Service (`/scan`) over HTTP — a SEPARATE process,
  3. obeys the returned verdict:
        block  → raise HTTPException 403 (request never reaches the provider),
        redact → overwrite the offending text in `data`, then forward,
        allow  → forward unchanged.

Fail-closed: if the DLP Service times out or errors, the request is BLOCKED
(DLP_FAIL_MODE=closed, the default).  Set DLP_FAIL_MODE=open to fail-open.

Registered from config.yaml:
    litellm_settings:
      callbacks: ["litellm_hooks.dlp_guardrail.dlp_guardrail_instance"]

NOTE on /v1/files: LiteLLM guardrails do NOT reliably run on the file-upload
endpoint, and by the time a chat request references a file it is only a file_id
(the bytes are gone).  So large files are scanned at upload time by the thin
gateway front door (gateway/front.py), NOT here.  This hook only sees text and
inline base64.
"""

import logging
import os
from typing import Any, Dict, List, Optional, Tuple

import httpx
from fastapi import HTTPException
from litellm.integrations.custom_logger import CustomLogger

logger = logging.getLogger("ai_dlp_proxy.guardrail")

DLP_SCAN_URL     = os.getenv("DLP_SCAN_URL", "http://localhost:8000/scan")
# Generous default: image OCR can take a few seconds and the guardrail is
# fail-closed, so too tight a timeout would falsely block clean images.
DLP_SCAN_TIMEOUT = float(os.getenv("DLP_SCAN_TIMEOUT", "30.0"))
# closed → block when the DLP Service is unreachable (safe default).
DLP_FAIL_MODE    = os.getenv("DLP_FAIL_MODE", "closed").strip().lower()


def _fail_verdict() -> Dict:
    """Verdict to use when the DLP Service cannot be reached."""
    if DLP_FAIL_MODE == "open":
        return {"verdict": "allow", "redacted_text": None, "pii_types": {},
                "infected_files": [], "event_id": None, "_dlp_error": True}
    return {"verdict": "block", "redacted_text": None,
            "pii_types": {"DLP_SERVICE_UNAVAILABLE": 1},
            "infected_files": [], "event_id": None, "_dlp_error": True}


async def _call_dlp(
    *,
    text: Optional[str] = None,
    files: Optional[List[Dict]] = None,
    model: str = "",
) -> Dict:
    """POST to the DLP Service. Fail-closed (or open) on any error/timeout."""
    payload = {
        "text": text,
        "files": files or [],
        "context": {
            "source": "chat",
            "host": "litellm-guardrail",
            "path": "/v1/chat/completions",
            "method": "POST",
            "model": model,
        },
    }
    try:
        async with httpx.AsyncClient(timeout=DLP_SCAN_TIMEOUT) as client:
            resp = await client.post(DLP_SCAN_URL, json=payload)
        if resp.status_code != 200:
            logger.error(f"[Guardrail] DLP /scan returned {resp.status_code}: {resp.text[:200]}")
            return _fail_verdict()
        return resp.json()
    except Exception as e:  # timeout, connection refused, bad JSON, …
        logger.error(f"[Guardrail] DLP /scan unreachable: {e!r} — fail-{DLP_FAIL_MODE}")
        return _fail_verdict()


# ── Extracting scannable content from the request ───────────────────────────────

def _text_slots(data: Dict) -> List[Tuple[Any, Any]]:
    """
    Return (container, key) pairs that point at every user-supplied text string
    in the request.  Writing container[key] = redacted puts the cleaned text back
    in place, preserving the exact message structure.

    Handles:
      - messages[].content as a plain string
      - messages[].content as a list of parts ({"type":"text","text": "..."})
      - top-level "prompt" / "input" (text & embedding endpoints), str or list
    """
    slots: List[Tuple[Any, Any]] = []

    for msg in data.get("messages", []) or []:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if isinstance(content, str) and content.strip():
            slots.append((msg, "content"))
        elif isinstance(content, list):
            for part in content:
                if (
                    isinstance(part, dict)
                    and part.get("type") == "text"
                    and isinstance(part.get("text"), str)
                    and part["text"].strip()
                ):
                    slots.append((part, "text"))

    for key in ("prompt", "input"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            slots.append((data, key))
        elif isinstance(val, list):
            for i, item in enumerate(val):
                if isinstance(item, str) and item.strip():
                    slots.append((val, i))

    return slots


_MIME_EXT = {
    "image/jpeg": "jpg", "image/jpg": "jpg", "image/png": "png",
    "image/gif": "gif", "image/bmp": "bmp", "image/webp": "webp",
    "image/tiff": "tif",
}


def _img_filename(media_type: str, default: str = "image.png") -> str:
    """Tên file (có đuôi) suy từ media_type để file_extractor route đúng sang OCR."""
    ext = _MIME_EXT.get((media_type or "").lower())
    return f"image.{ext}" if ext else default


def _embedded_files(data: Dict) -> List[Dict]:
    """
    Extract files embedded directly as base64 inside the request.

    Supports both shapes:
      OpenAI   : {"type":"file","file":{"filename":"x.pdf","file_data":"data:...;base64,...."}}
      Anthropic: {"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"...."}}

    Inline IMAGES are ALSO collected and OCR-scanned by the DLP Service (a photo
    of an ID card / screenshot can carry PII):
      OpenAI   : {"type":"image_url","image_url":{"url":"data:image/png;base64,...."}}
      Anthropic: {"type":"image","source":{"type":"base64","media_type":"image/png","data":"...."}}
    (Remote image URLs — http(s) — are not fetched here; only inline base64.)
    """
    files: List[Dict] = []
    for msg in data.get("messages", []) or []:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        for part in content:
            if not isinstance(part, dict):
                continue
            ptype = part.get("type")
            # OpenAI file part
            if ptype == "file" and isinstance(part.get("file"), dict):
                fobj = part["file"]
                data_url = fobj.get("file_data") or ""
                if isinstance(data_url, str) and ";base64," in data_url:
                    files.append({
                        "filename": fobj.get("filename", "upload.bin"),
                        "content_b64": data_url,
                        "mime": "",
                    })
            # OpenAI inline image (vision)
            elif ptype == "image_url" and isinstance(part.get("image_url"), dict):
                url = part["image_url"].get("url") or ""
                if isinstance(url, str) and ";base64," in url:
                    media = url.split(";base64,", 1)[0].split("data:", 1)[-1]
                    files.append({
                        "filename": _img_filename(media),
                        "content_b64": url,
                        "mime": media,
                    })
            # Anthropic document block
            elif ptype == "document" and isinstance(part.get("source"), dict):
                src = part["source"]
                if src.get("type") == "base64" and src.get("data"):
                    files.append({
                        "filename": "document.bin",
                        "content_b64": src.get("data", ""),
                        "mime": src.get("media_type", ""),
                    })
            # Anthropic inline image
            elif ptype == "image" and isinstance(part.get("source"), dict):
                src = part["source"]
                if src.get("type") == "base64" and src.get("data"):
                    media = src.get("media_type", "")
                    files.append({
                        "filename": _img_filename(media),
                        "content_b64": src.get("data", ""),
                        "mime": media,
                    })
    return files


def _block_exc(result: Dict, *, is_file: bool) -> HTTPException:
    """Build a Vietnamese 403 from a block verdict."""
    if result.get("_dlp_error"):
        msg = ("🚫 Yêu cầu bị CHẶN: dịch vụ DLP không phản hồi nên hệ thống "
               "chặn theo chính sách an toàn (fail-closed). Vui lòng thử lại sau.")
    elif is_file:
        labels = ", ".join(
            f.get("label") or f.get("filename", "?")
            for f in result.get("infected_files", [])
        ) or "tài liệu mật"
        msg = (f"🚫 Yêu cầu bị CHẶN bởi AI DLP: tệp đính kèm khớp tài liệu "
               f"mật ({labels}). Nội dung không được gửi tới nhà cung cấp AI.")
    else:
        entities = ", ".join((result.get("pii_types") or {}).keys()) or "thông tin nhạy cảm"
        msg = (f"🚫 Yêu cầu bị CHẶN bởi AI DLP: phát hiện {entities}. "
               f"Nội dung không được gửi tới nhà cung cấp AI.")
    detail = {
        "error": "blocked_by_ai_dlp",
        "message": msg,
        "pii_types": result.get("pii_types", {}) or {},
        "infected_files": result.get("infected_files", []),
        "event_id": result.get("event_id"),
    }
    return HTTPException(status_code=403, detail=detail)


# ── The guardrail ───────────────────────────────────────────────────────────────

class DLPGuardrail(CustomLogger):
    """Thin pre-call guardrail — all decisions come from the DLP Service."""

    async def async_pre_call_hook(
        self,
        user_api_key_dict: Any,
        cache: Any,
        data: dict,
        call_type: str,
    ):
        if not isinstance(data, dict):
            return data
        model = data.get("model", "")

        # 1. Inline base64 files (rare in chat) → one /scan call.
        files = _embedded_files(data)
        if files:
            result = await _call_dlp(files=files, model=model)
            if result.get("verdict") == "block":
                raise _block_exc(result, is_file=True)

        # 2. Text content, scanned per slot so redaction maps back exactly.
        for container, key in _text_slots(data):
            text = container[key]
            result = await _call_dlp(text=text, model=model)
            verdict = result.get("verdict", "allow")
            if verdict == "block":
                raise _block_exc(result, is_file=False)
            if verdict == "redact" and result.get("redacted_text") is not None:
                container[key] = result["redacted_text"]
                logger.info(f"[Guardrail] Redacted PII in request to model={model}")

        return data

    async def async_post_call_success_hook(
        self,
        data: dict,
        user_api_key_dict: Any,
        response: Any,
    ):
        # TODO (out of scope): scan the MODEL's response for data leakage /
        # exfiltration before returning it to the client. The DLP engine already
        # supports this (engine.redact); only the wiring + a /scan-response mode
        # are missing. Left as a no-op pass-through for now.
        return response


# Module-level instance referenced from config.yaml.
dlp_guardrail_instance = DLPGuardrail()
