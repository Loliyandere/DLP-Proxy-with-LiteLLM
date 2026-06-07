"""
dlp/confidential_scan.py
------------------------
Confidential-document pre-check (exact hash + document fingerprint) plus the
shared stats helpers.

This logic was previously inlined in addons/dlp_addon.py (the mitmproxy addon).
It is moved here UNCHANGED — only the mitmproxy `ctx.log` calls are swapped for
the standard `logging` module — so the DLP Service can reuse the exact same
detection behaviour without depending on mitmproxy.

Order, per the finalized design:
  1. exact SHA256 hash   — works even when text extraction yields nothing
                           (e.g. image-only / scanned PDFs).
  2. document fingerprint — containment of stored confidential shingles in the
                           uploaded candidate's shingles.
OCR is out of scope: image-only files cannot be fingerprinted (no text) and are
therefore covered by the hash layer only.
"""

import asyncio
import logging
import os
from typing import Dict, List, Optional

from dlp.file_extractor import extract_text
from dlp import fingerprint_engine

logger = logging.getLogger("ai_dlp_proxy.confidential_scan")

# Entity types emitted by the confidential-document layer (see fingerprint_engine).
ENTITY_FILE_HASH   = fingerprint_engine.ENTITY_FILE_HASH
ENTITY_FINGERPRINT = fingerprint_engine.ENTITY_FINGERPRINT

# Max upload size (bytes) we will hash / extract / fingerprint.  Larger bodies
# are skipped gracefully (allowed through) so a multi-hundred-MB upload cannot
# stall the event loop or blow up memory.  Default 25 MiB.
_MAX_UPLOAD_BYTES = int(os.getenv("DLP_MAX_UPLOAD_BYTES", str(25 * 1024 * 1024)))


# ── Stats helpers (shared) ──────────────────────────────────────────────────────

def empty_stats() -> Dict:
    return {"static_replacements": 0, "ml_replacements": 0, "pii_types": {}, "matches": []}


def has_detection(stats: Dict) -> bool:
    return bool(
        stats.get("static_replacements")
        or stats.get("ml_replacements")
        or stats.get("pii_types")
        or stats.get("matches")
    )


def merge_stats(total: Dict, child: Dict) -> None:
    total["static_replacements"] += child.get("static_replacements", 0)
    total["ml_replacements"]     += child.get("ml_replacements", 0)
    for pii_type, count in child.get("pii_types", {}).items():
        total["pii_types"][pii_type] = total["pii_types"].get(pii_type, 0) + count
    total["matches"].extend(child.get("matches", []))


# ── Confidential document layer (hash + fingerprint) ────────────────────────────

def is_oversized(size: int) -> bool:
    """True if a body is too large to hash/extract/fingerprint (skip gracefully)."""
    return size > _MAX_UPLOAD_BYTES


def _match_confidential_hash(raw: bytes) -> Optional[Dict]:
    """Return the matching confidential-hash entry for raw bytes, else None."""
    digest = fingerprint_engine.sha256_bytes(raw)
    for entry in fingerprint_engine.load_hashes().get("files", []):
        if entry.get("sha256") == digest:
            return entry
    return None


def _match_confidential_fingerprint(text: str) -> Optional[Dict]:
    """
    Fingerprint the candidate text and return the best containment match across
    all enrolled documents, else None.  Each document is shingled with its OWN
    shingle_size, so the candidate is fingerprinted once per distinct size.
    Pure-CPU — call via asyncio.to_thread from async hooks.
    """
    docs = fingerprint_engine.load_fingerprints().get("documents", [])
    if not docs or not text:
        return None
    by_size: Dict[int, List[Dict]] = {}
    for d in docs:
        size = int(d.get("shingle_size", fingerprint_engine.DEFAULT_SHINGLE_SIZE))
        by_size.setdefault(size, []).append(d)
    best: Optional[Dict] = None
    for size, group in by_size.items():
        candidate_fp = fingerprint_engine.fingerprint_text(text, size)
        match = fingerprint_engine.match_any(candidate_fp, group)
        if match and (best is None or match["score"] > best["score"]):
            best = match
    return best


def _confidential_stats(
    entity_type: str,
    *,
    label: str,
    score: float,
    match_id: str,
    filename: str,
) -> Dict:
    """
    Build a stats dict for a confidential-document match that plugs straight
    into the existing audit / alert / rule-engine machinery.

    - pii_types carries the entity so rule_engine.get_effective_action() →
      "block" and needs_alert() → True.
    - hash matches count as a static (exact) hit; fingerprint matches as an ML
      (similarity) hit.  Either way total_hits >= 1 so the alerter fires.
    - No raw document content is stored — only metadata (label, id, score).
    """
    stats = empty_stats()
    is_hash = entity_type == ENTITY_FILE_HASH
    if is_hash:
        stats["static_replacements"] = 1
        method = "sha256"
    else:
        stats["ml_replacements"] = 1
        method = "fingerprint"
    stats["pii_types"][entity_type] = 1
    stats["matches"].append({
        "type": entity_type, "start": 0, "end": 0,
        "method": method, "score": round(float(score), 4),
    })
    stats["infected_files"] = [{
        "filename": filename,
        "label":    label,
        "match_id": match_id,
        "entity":   entity_type,
        "score":    round(float(score), 4),
    }]
    return stats


def scan_confidential_hash(raw: bytes, filename: str) -> Optional[Dict]:
    """
    Confidential pre-check that needs NO text: exact SHA256 of the raw bytes
    (image-PDF safety net).  Returns a block-stats dict on a match, else None.

    Oversized bodies are skipped here (and the caller should also skip the
    text-based fingerprint step for them).  SHA256 is CPU-cheap relative to OCR,
    so it runs inline.
    """
    if not raw or is_oversized(len(raw)):
        if raw:
            logger.info(
                f"[DLP] '{filename}' {len(raw):,}b > max {_MAX_UPLOAD_BYTES:,}b — "
                f"skip confidential scan"
            )
        return None

    entry = _match_confidential_hash(raw)
    if entry:
        logger.warning(f"[DLP] CONFIDENTIAL_FILE_HASH match '{filename}': {entry.get('label')}")
        return _confidential_stats(
            ENTITY_FILE_HASH, label=entry.get("label", ""),
            score=1.0, match_id=entry.get("id", ""), filename=filename,
        )
    return None


async def scan_confidential_fingerprint(text: str, filename: str) -> Optional[Dict]:
    """
    Document fingerprint containment given ALREADY-EXTRACTED text.  Returns a
    block-stats dict on a match, else None.

    Taking pre-extracted text (instead of raw bytes) lets the caller extract
    ONCE and reuse it for both this check and the content scan — avoiding a
    second, expensive OCR pass on image uploads.  Pure-CPU shingling runs in a
    worker thread.
    """
    if not text:
        return None
    docs = fingerprint_engine.load_fingerprints().get("documents", [])
    if not docs:
        return None
    match = await asyncio.to_thread(_match_confidential_fingerprint, text)
    if match:
        logger.warning(
            f"[DLP] CONFIDENTIAL_DOCUMENT_FINGERPRINT match '{filename}': "
            f"{match.get('label')} score={match.get('score')}"
        )
        return _confidential_stats(
            ENTITY_FINGERPRINT, label=match.get("label", ""),
            score=match.get("score", 0.0), match_id=match.get("id", ""),
            filename=filename,
        )
    return None


async def scan_confidential_file(raw: bytes, filename: str) -> Optional[Dict]:
    """
    Confidential pre-check for a single file's raw bytes (hash, then fingerprint).

    NOTE: extracts text itself, so callers that ALSO need the extracted text for
    a content scan should instead call scan_confidential_hash() +
    scan_confidential_fingerprint() around a single extract_text() to avoid a
    duplicate OCR pass.  Kept for standalone callers/tests.
    """
    conf = scan_confidential_hash(raw, filename)
    if conf is not None:
        return conf
    if not raw or is_oversized(len(raw)):
        return None
    docs = fingerprint_engine.load_fingerprints().get("documents", [])
    if not docs:
        return None
    result = await asyncio.to_thread(extract_text, raw, filename)
    if result is None or not result.text:
        return None
    return await scan_confidential_fingerprint(result.text, filename)
