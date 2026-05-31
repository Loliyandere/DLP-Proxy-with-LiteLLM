"""
dlp/fingerprint_engine.py
-------------------------
Document fingerprinting + confidential file-hash engine (stdlib only).

Hai cơ chế phát hiện tài liệu mật:

  1. Exact hash   : SHA256 của raw bytes → khớp tuyệt đối.
                    Hoạt động cả khi KHÔNG trích được text (vd: PDF scan ảnh).
  2. Fingerprint  : normalize → word-shingle → SHA256 mỗi shingle → set.
                    So khớp bằng CONTAINMENT (không phải Jaccard):
                        score = |A ∩ B| / |A|
                    với A = shingles của tài liệu mật đã lưu,
                        B = shingles của file đang upload.
                    → bắt được cả khi người dùng chỉ copy 1 phần tài liệu mật
                      vào file lớn hơn.

Thiết kế cố định:
  - Một fingerprint duy nhất / tài liệu (key "original"). KHÔNG có biến thể
    bỏ dấu. Dấu tiếng Việt được GIỮ NGUYÊN.
  - Shingle size cấu hình được, mặc định 5 (word shingles).
  - OCR ngoài phạm vi → file chỉ-có-ảnh không fingerprint được (lớp hash lo).

Chỉ dùng stdlib: hashlib, unicodedata, re, json, os, tempfile, datetime.
"""

import hashlib
import json
import os
import re
import tempfile
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

# ── Config file paths ──────────────────────────────────────────────────────────

PROJECT_ROOT     = Path(__file__).resolve().parent.parent
HASHES_PATH      = PROJECT_ROOT / "config" / "confidential_hashes.json"
FINGERPRINTS_PATH = PROJECT_ROOT / "config" / "document_fingerprints.json"

DEFAULT_SHINGLE_SIZE = 5
DEFAULT_THRESHOLD    = 0.35

# Entity types emitted to the rest of the DLP pipeline.
ENTITY_FILE_HASH   = "CONFIDENTIAL_FILE_HASH"
ENTITY_FINGERPRINT = "CONFIDENTIAL_DOCUMENT_FINGERPRINT"

# Strip everything that is NOT a Unicode word char or whitespace.
# `\w` (str pattern) already matches Vietnamese letters + digits + underscore.
_NON_WORD_RE = re.compile(r"[^\w\s]", re.UNICODE)
_WS_RE       = re.compile(r"\s+", re.UNICODE)


# ── Text normalisation & shingling ──────────────────────────────────────────────

def normalize_text(text: str) -> str:
    """
    Chuẩn hoá text trước khi shingle.

    - NFC (composed form) — ổn định cho tiếng Việt có dấu.
    - lowercase (Unicode-aware).
    - bỏ dấu câu / ký tự không phải word, GIỮ chữ + số (kể cả chữ có dấu).
    - gộp mọi whitespace thành 1 space, strip 2 đầu.
    - KHÔNG bỏ dấu tiếng Việt.
    """
    if not text:
        return ""
    text = unicodedata.normalize("NFC", text)
    text = text.lower()
    text = _NON_WORD_RE.sub(" ", text)
    text = _WS_RE.sub(" ", text).strip()
    return text


def generate_shingles(text: str, shingle_size: int = DEFAULT_SHINGLE_SIZE) -> List[str]:
    """
    Sinh word-shingle (n-gram theo từ), nối bằng 1 space.

    Nếu số từ < n → trả về ĐÚNG MỘT shingle gồm toàn bộ từ (để tài liệu ngắn
    vẫn có fingerprint). Text rỗng → [].
    """
    words = text.split()
    if not words:
        return []
    n = max(1, shingle_size)
    if len(words) < n:
        return [" ".join(words)]
    return [" ".join(words[i:i + n]) for i in range(len(words) - n + 1)]


def fingerprint_text(text: str, shingle_size: int = DEFAULT_SHINGLE_SIZE) -> Set[str]:
    """
    text → normalize → shingle → SHA256 hexdigest mỗi shingle → set.

    Trả về set để loại trùng và cho phép tính containment bằng phép giao tập.
    """
    normalized = normalize_text(text)
    shingles   = generate_shingles(normalized, shingle_size)
    return {hashlib.sha256(s.encode("utf-8")).hexdigest() for s in shingles}


# ── Similarity (CONTAINMENT, not Jaccard) ───────────────────────────────────────

def containment_score(stored: Set[str], candidate: Set[str]) -> float:
    """
    Containment của tài liệu mật trong file ứng viên:

        score = |stored ∩ candidate| / |stored|

    stored rỗng → 0.0 (không có gì để khớp).
    """
    if not stored:
        return 0.0
    return len(stored & candidate) / len(stored)


def match_document(
    candidate_fp: Set[str],
    stored_doc: Dict,
    default_threshold: float = DEFAULT_THRESHOLD,
) -> Optional[Dict]:
    """
    So 1 fingerprint ứng viên với 1 tài liệu mật đã lưu.

    Ngưỡng lấy từ stored_doc["threshold"], fallback default_threshold.
    Khớp (score >= threshold) → trả dict tóm tắt; ngược lại None.
    """
    stored_list = stored_doc.get("fingerprints", {}).get("original", [])
    stored_set  = set(stored_list)
    score = containment_score(stored_set, candidate_fp)

    threshold = stored_doc.get("threshold", default_threshold)
    if threshold is None:
        threshold = default_threshold

    if score >= threshold:
        return {
            "id":          stored_doc.get("id", ""),
            "label":       stored_doc.get("label", ""),
            "severity":    stored_doc.get("severity", "high"),
            "action":      stored_doc.get("action", "block"),
            "score":       round(score, 4),
            "entity_type": ENTITY_FINGERPRINT,
        }
    return None


def match_any(
    candidate_fp: Set[str],
    documents: Iterable[Dict],
    default_threshold: float = DEFAULT_THRESHOLD,
) -> Optional[Dict]:
    """
    So fingerprint ứng viên với mọi tài liệu mật.

    Trả về tài liệu có ĐIỂM CAO NHẤT mà vẫn vượt ngưỡng RIÊNG của nó;
    không cái nào vượt → None.
    """
    best: Optional[Dict] = None
    for doc in documents:
        match = match_document(candidate_fp, doc, default_threshold)
        if match is None:
            continue
        if best is None or match["score"] > best["score"]:
            best = match
    return best


# ── Raw-byte hashing ────────────────────────────────────────────────────────────

def sha256_bytes(data: bytes) -> str:
    """SHA256 hexdigest của raw bytes."""
    return hashlib.sha256(data).hexdigest()


# ── Atomic JSON load / save ──────────────────────────────────────────────────────

def _utc_now_iso() -> str:
    """ISO-8601 UTC, khớp định dạng audit_logger: 2026-05-30T07:30:00Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path: Path, data: Dict) -> None:
    """
    Ghi JSON nguyên tử: temp file CÙNG THƯ MỤC → flush → fsync → os.replace.
    Tránh để lại file dở hoặc temp residue khi có lỗi giữa chừng.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        # Dọn temp nếu replace chưa kịp xảy ra.
        try:
            if os.path.exists(tmp_name):
                os.remove(tmp_name)
        except OSError:
            pass
        raise


def _load_json(path: Path, empty: Dict) -> Dict:
    """Đọc JSON; file thiếu / hỏng → trả về cấu trúc rỗng (defensive copy)."""
    path = Path(path)
    if not path.exists():
        return json.loads(json.dumps(empty))
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return json.loads(json.dumps(empty))
        return data
    except (json.JSONDecodeError, OSError):
        return json.loads(json.dumps(empty))


# NOTE: load/save resolve the module-level path at CALL time (not as a default
# argument) so tests can redirect storage by monkeypatching HASHES_PATH /
# FINGERPRINTS_PATH, and callers (addon, dashboard) automatically follow.

def load_hashes(path: Optional[Path] = None) -> Dict:
    """Đọc confidential_hashes.json. Thiếu → {"files": []}."""
    data = _load_json(path if path is not None else HASHES_PATH, {"files": []})
    data.setdefault("files", [])
    return data


def save_hashes(data: Dict, path: Optional[Path] = None) -> None:
    """Ghi nguyên tử confidential_hashes.json."""
    _atomic_write_json(Path(path if path is not None else HASHES_PATH), data)


def load_fingerprints(path: Optional[Path] = None) -> Dict:
    """Đọc document_fingerprints.json. Thiếu → {"documents": []}."""
    data = _load_json(path if path is not None else FINGERPRINTS_PATH, {"documents": []})
    data.setdefault("documents", [])
    return data


def save_fingerprints(data: Dict, path: Optional[Path] = None) -> None:
    """Ghi nguyên tử document_fingerprints.json."""
    _atomic_write_json(Path(path if path is not None else FINGERPRINTS_PATH), data)


# ── Entry builders (schema phải khớp config JSON) ────────────────────────────────

def build_hash_entry(
    sha256: str,
    filename: str,
    label: str,
    severity: str = "high",
    action: str = "block",
    created_at: Optional[str] = None,
) -> Dict:
    """
    Tạo entry cho confidential_hashes.json:
        {id, sha256, filename, label, severity, action, created_at}

    id suy ra từ chính sha256 (ổn định + chống trùng): "hash_" + sha256[:16].
    """
    return {
        "id":         "hash_" + sha256[:16],
        "sha256":     sha256,
        "filename":   filename,
        "label":      label,
        "severity":   severity,
        "action":     action,
        "created_at": created_at or _utc_now_iso(),
    }


def build_document_entry(
    label: str,
    source_file: str,
    fingerprints: Iterable[str],
    severity: str = "high",
    action: str = "block",
    threshold: float = DEFAULT_THRESHOLD,
    shingle_size: int = DEFAULT_SHINGLE_SIZE,
    created_at: Optional[str] = None,
) -> Dict:
    """
    Tạo entry cho document_fingerprints.json:
        {id, label, source_file, severity, action, threshold,
         shingle_size, fingerprints: {original: [...]}, created_at}

    id suy ra từ chính tập fingerprint (đã sort) → ổn định, chống trùng,
    không cần uuid: "doc_" + sha256(joined)[:16].
    """
    fp_list = sorted(set(fingerprints))
    digest  = hashlib.sha256("".join(fp_list).encode("utf-8")).hexdigest()
    return {
        "id":           "doc_" + digest[:16],
        "label":        label,
        "source_file":  source_file,
        "severity":     severity,
        "action":       action,
        "threshold":    threshold,
        "shingle_size": shingle_size,
        "fingerprints": {"original": fp_list},
        "created_at":   created_at or _utc_now_iso(),
    }
