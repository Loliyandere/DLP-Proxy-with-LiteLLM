"""
dashboard/app.py
----------------
Admin dashboard backend cho AI DLP Proxy (FastAPI, CHỈ localhost).

Mục đích:
  - Xem audit log realtime + thống kê tổng hợp.
  - Enroll tài liệu mật: upload → preview → confirm → ghi vào
    config/confidential_hashes.json + config/document_fingerprints.json
    (qua các save helper nguyên tử của fingerprint_engine).
  - Quản lý (liệt kê / xoá) hash & fingerprint đã enroll.

Nguyên tắc an toàn:
  - Bind 127.0.0.1 (mặc định cổng 9000). KHÔNG mở ra ngoài.
  - KHÔNG trả về nội dung gốc của tài liệu — chỉ metadata + hash.
  - KHÔNG đọc/ghi đường dẫn tuỳ ý: chỉ thao tác 2 file config + thư mục log
    cố định. Xoá theo id, không theo path → không path traversal.
  - KHÔNG lưu file mẫu người dùng upload (preview/enroll đọc bytes rồi bỏ).
  - Giới hạn kích thước upload.
  - Mật khẩu admin tuỳ chọn qua env DLP_DASHBOARD_PASSWORD (HTTP Basic +
    secrets.compare_digest). Không set → không yêu cầu auth.
"""

import json
import os
import secrets
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles

from dlp import fingerprint_engine as fe
from dlp.file_extractor import extract_text

# ── Config ──────────────────────────────────────────────────────────────────

HOST = os.getenv("DLP_DASHBOARD_HOST", "127.0.0.1")
PORT = int(os.getenv("DLP_DASHBOARD_PORT", "9000"))

# Giới hạn upload cho preview/enroll (mặc định 25 MiB).
MAX_UPLOAD_BYTES = int(os.getenv("DLP_DASHBOARD_MAX_UPLOAD_BYTES", str(25 * 1024 * 1024)))

# Thư mục log audit (khớp dlp/audit_logger.py).
LOG_DIR = Path(os.getenv("DLP_LOG_DIR", str(fe.PROJECT_ROOT / "logs")))

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(title="AI DLP Proxy — Admin Dashboard", docs_url=None, redoc_url=None)

_basic = HTTPBasic(auto_error=False)


# ── Auth (optional) ───────────────────────────────────────────────────────────

def require_auth(credentials: Optional[HTTPBasicCredentials] = Depends(_basic)) -> bool:
    """
    HTTP Basic auth nếu DLP_DASHBOARD_PASSWORD được set; ngược lại bỏ qua.
    So sánh bằng secrets.compare_digest để chống timing attack.
    """
    password = os.getenv("DLP_DASHBOARD_PASSWORD", "")
    if not password:
        return True
    ok = (
        credentials is not None
        and secrets.compare_digest(credentials.password, password)
    )
    if not ok:
        raise HTTPException(
            status_code=401,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Basic"},
        )
    return True


# ── Helpers ───────────────────────────────────────────────────────────────────

async def _read_capped(file: UploadFile) -> bytes:
    """Đọc upload, từ chối nếu vượt MAX_UPLOAD_BYTES (đọc tối đa MAX+1)."""
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File quá lớn (> {MAX_UPLOAD_BYTES:,} bytes)",
        )
    return raw


def _safe_name(name: Optional[str]) -> str:
    """Chỉ giữ basename — chống path traversal trong tên file upload."""
    return os.path.basename(name or "upload.bin") or "upload.bin"


def _tail_jsonl_lines(path: Path, limit: int) -> List[str]:
    """
    Đọc `limit` dòng cuối của file JSONL bằng cách seek từ cuối theo block,
    KHÔNG nạp toàn bộ file vào RAM.
    """
    if not path.exists():
        return []
    block = 8192
    data = b""
    with path.open("rb") as f:
        f.seek(0, os.SEEK_END)
        pos = f.tell()
        # Đọc lùi cho tới khi đủ số xuống dòng hoặc hết file.
        while pos > 0 and data.count(b"\n") <= limit:
            read = min(block, pos)
            pos -= read
            f.seek(pos)
            data = f.read(read) + data
    lines = [ln for ln in data.split(b"\n") if ln.strip()]
    return [ln.decode("utf-8", errors="ignore") for ln in lines[-limit:]]


def _newest_log_file() -> Optional[Path]:
    """File dlp_audit_*.jsonl mới nhất (hoặc dlp_audit.jsonl nếu single)."""
    if not LOG_DIR.exists():
        return None
    candidates = sorted(LOG_DIR.glob("dlp_audit*.jsonl"), key=lambda p: p.stat().st_mtime)
    return candidates[-1] if candidates else None


def _sanitize_event(ev: Dict) -> Dict:
    """Trích các trường an toàn để hiển thị (không có giá trị PII gốc)."""
    extra = ev.get("extra", {}) or {}
    infected = []
    for f in extra.get("infected_files", []) or []:
        infected.append({
            "filename": f.get("filename", ""),
            "label":    f.get("label", ""),
            "entity":   f.get("entity", ""),
            "score":    f.get("score"),
            "pii_types": f.get("pii_types", {}),
        })
    return {
        "event_id":   ev.get("event_id", ""),
        "timestamp":  ev.get("timestamp", ""),
        "action":     ev.get("action", ""),
        "host":       ev.get("host", ""),
        "path":       ev.get("path", ""),
        "method":     ev.get("method", ""),
        "total_hits": ev.get("total_hits", 0),
        "pii_types":  ev.get("pii_types", {}),
        "infected_files": infected,
    }


# ── Endpoints: health / logs / stats ────────────────────────────────────────────

@app.get("/api/health")
def health() -> Dict:
    return {"status": "ok", "service": "ai-dlp-proxy-dashboard"}


@app.get("/api/logs/recent")
def logs_recent(limit: int = 100, _: bool = Depends(require_auth)) -> Dict:
    """Trả về `limit` audit event mới nhất (tail file mới nhất, không load cả file)."""
    limit = max(1, min(int(limit), 1000))
    path = _newest_log_file()
    events: List[Dict] = []
    if path is not None:
        for line in _tail_jsonl_lines(path, limit):
            try:
                events.append(_sanitize_event(json.loads(line)))
            except json.JSONDecodeError:
                continue
    # Mới nhất trước.
    events.reverse()
    return {"count": len(events), "events": events}


@app.get("/api/logs/{event_id}")
def log_detail(event_id: str, _: bool = Depends(require_auth)) -> Dict:
    """
    FULL metadata của 1 event theo event_id (để hiển thị khi click vào log).

    An toàn: event đã được audit_logger lưu KHÔNG chứa giá trị PII gốc / nội dung
    prompt (chỉ type/vị trí/method/score). Quét newest-first; event_id là duy nhất.
    """
    if not event_id or len(event_id) > 100:
        raise HTTPException(status_code=400, detail="event_id không hợp lệ")
    if LOG_DIR.exists():
        files = sorted(LOG_DIR.glob("dlp_audit*.jsonl"),
                       key=lambda p: p.stat().st_mtime, reverse=True)
        for log_file in files:
            try:
                with log_file.open("r", encoding="utf-8") as f:
                    for line in f:                       # streaming
                        if event_id not in line:         # khớp nhanh trước khi parse
                            continue
                        try:
                            ev = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if ev.get("event_id") == event_id:
                            return ev
            except OSError:
                continue
    raise HTTPException(status_code=404, detail="event không tồn tại")


@app.get("/api/stats")
def stats(_: bool = Depends(require_auth)) -> Dict:
    """
    Tổng hợp toàn bộ log (stream từng dòng, không nạp cả file vào RAM):
      total events, blocked, redacted, file uploads scanned,
      hash matches, fingerprint matches.
    """
    agg = {
        "total_events":         0,
        "blocked":              0,
        "redacted":             0,
        "logged":               0,
        "file_uploads_scanned": 0,
        "hash_matches":         0,
        "fingerprint_matches":  0,
    }
    if LOG_DIR.exists():
        for log_file in sorted(LOG_DIR.glob("dlp_audit*.jsonl")):
            try:
                with log_file.open("r", encoding="utf-8") as f:
                    for line in f:                 # streaming, 1 dòng / lần
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            ev = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        agg["total_events"] += 1
                        action = ev.get("action", "")
                        if action == "block":
                            agg["blocked"] += 1
                        elif action == "redact":
                            agg["redacted"] += 1
                        elif action == "log":
                            agg["logged"] += 1
                        extra = ev.get("extra", {}) or {}
                        if extra.get("infected_files"):
                            agg["file_uploads_scanned"] += 1
                        pii = ev.get("pii_types", {}) or {}
                        if fe.ENTITY_FILE_HASH in pii:
                            agg["hash_matches"] += 1
                        if fe.ENTITY_FINGERPRINT in pii:
                            agg["fingerprint_matches"] += 1
            except OSError:
                continue
    return agg


# ── Endpoints: confidential listing ──────────────────────────────────────────────

@app.get("/api/confidential/hashes")
def list_hashes(_: bool = Depends(require_auth)) -> Dict:
    """Liệt kê hash đã enroll (metadata; sha256 là hash, không phải nội dung)."""
    files = fe.load_hashes().get("files", [])
    return {"count": len(files), "files": files}


@app.get("/api/confidential/fingerprints")
def list_fingerprints(_: bool = Depends(require_auth)) -> Dict:
    """Liệt kê tài liệu fingerprint — KHÔNG trả mảng fingerprint, chỉ trả số lượng."""
    docs = fe.load_fingerprints().get("documents", [])
    out = []
    for d in docs:
        out.append({
            "id":               d.get("id", ""),
            "label":            d.get("label", ""),
            "source_file":      d.get("source_file", ""),
            "severity":         d.get("severity", ""),
            "action":           d.get("action", ""),
            "threshold":        d.get("threshold"),
            "shingle_size":     d.get("shingle_size"),
            "fingerprint_count": len(d.get("fingerprints", {}).get("original", [])),
            "created_at":       d.get("created_at", ""),
        })
    return {"count": len(out), "documents": out}


# ── Endpoints: preview / enroll ──────────────────────────────────────────────────

@app.post("/api/confidential/preview")
async def preview(file: UploadFile = File(...), _: bool = Depends(require_auth)) -> Dict:
    """
    Upload tạm để xem trước — KHÔNG lưu gì.
    Trả về: filename, size, sha256 prefix, số ký tự trích được, số shingle,
    và gợi ý metadata (label/severity/action/threshold/shingle_size).
    """
    raw = await _read_capped(file)
    filename = _safe_name(file.filename)
    sha = fe.sha256_bytes(raw)

    result = extract_text(raw, filename)
    char_count = len(result.text) if result and result.text else 0
    shingles = fe.fingerprint_text(result.text) if result and result.text else set()

    stem = filename.rsplit(".", 1)[0] if "." in filename else filename
    return {
        "filename":       filename,
        "size":           len(raw),
        "sha256_prefix":  sha[:16],
        "char_count":     char_count,
        "shingle_count":  len(shingles),
        "fingerprintable": len(shingles) > 0,
        "suggested": {
            "label":        stem,
            "severity":     "high",
            "action":       "block",
            "threshold":    fe.DEFAULT_THRESHOLD,
            "shingle_size": fe.DEFAULT_SHINGLE_SIZE,
        },
    }


@app.post("/api/confidential/enroll")
async def enroll(
    file: UploadFile = File(...),
    label: str = Form(...),
    severity: str = Form("high"),
    action: str = Form("block"),
    threshold: float = Form(fe.DEFAULT_THRESHOLD),
    shingle_size: int = Form(fe.DEFAULT_SHINGLE_SIZE),
    _: bool = Depends(require_auth),
) -> Dict:
    """
    Xác nhận metadata → ghi vào 2 file config (atomic, qua save helper).

    - Hash entry: LUÔN thêm (lớp an toàn cho cả file chỉ-ảnh không trích được text).
    - Fingerprint entry: chỉ thêm khi trích được text → sinh được shingle.
    Trùng (cùng sha256 / cùng tập fingerprint) → bỏ qua, không tạo bản sao.
    KHÔNG lưu file mẫu.
    """
    raw = await _read_capped(file)
    filename = _safe_name(file.filename)
    sha = fe.sha256_bytes(raw)
    added: Dict[str, Optional[str]] = {"hash": None, "fingerprint": None}

    # 1. Hash entry (luôn enroll)
    hashes = fe.load_hashes()
    if any(e.get("sha256") == sha for e in hashes["files"]):
        added["hash"] = "exists"
    else:
        entry = fe.build_hash_entry(sha, filename, label, severity, action)
        hashes["files"].append(entry)
        fe.save_hashes(hashes)
        added["hash"] = entry["id"]

    # 2. Fingerprint entry (nếu trích được text)
    result = extract_text(raw, filename)
    if result and result.text:
        fps = fe.fingerprint_text(result.text, shingle_size)
        if fps:
            doc = fe.build_document_entry(
                label, filename, fps, severity, action, threshold, shingle_size,
            )
            docs = fe.load_fingerprints()
            if any(d.get("id") == doc["id"] for d in docs["documents"]):
                added["fingerprint"] = "exists"
            else:
                docs["documents"].append(doc)
                fe.save_fingerprints(docs)
                added["fingerprint"] = doc["id"]

    return {"status": "ok", "filename": filename, "added": added}


# ── Endpoints: delete ────────────────────────────────────────────────────────────

@app.delete("/api/confidential/hashes/{entry_id}")
def delete_hash(entry_id: str, _: bool = Depends(require_auth)) -> Dict:
    data = fe.load_hashes()
    kept = [e for e in data["files"] if e.get("id") != entry_id]
    if len(kept) == len(data["files"]):
        raise HTTPException(status_code=404, detail="hash id không tồn tại")
    data["files"] = kept
    fe.save_hashes(data)
    return {"status": "deleted", "id": entry_id}


@app.delete("/api/confidential/fingerprints/{doc_id}")
def delete_fingerprint(doc_id: str, _: bool = Depends(require_auth)) -> Dict:
    data = fe.load_fingerprints()
    kept = [d for d in data["documents"] if d.get("id") != doc_id]
    if len(kept) == len(data["documents"]):
        raise HTTPException(status_code=404, detail="document id không tồn tại")
    data["documents"] = kept
    fe.save_fingerprints(data)
    return {"status": "deleted", "id": doc_id}


# ── Static frontend (mount cuối — sau khi mọi /api route đã đăng ký) ──────────────

if STATIC_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")


def main() -> None:
    import uvicorn
    uvicorn.run(app, host=HOST, port=PORT)


if __name__ == "__main__":
    main()
