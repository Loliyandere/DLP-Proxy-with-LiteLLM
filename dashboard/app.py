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
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

import yaml
from fastapi import Depends, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from dlp import fingerprint_engine as fe
from dlp.file_extractor import extract_text

# ── Config ──────────────────────────────────────────────────────────────────

HOST = os.getenv("DLP_DASHBOARD_HOST", "127.0.0.1")
PORT = int(os.getenv("DLP_DASHBOARD_PORT", "9000"))

# Giới hạn upload cho preview/enroll (mặc định 25 MiB).
MAX_UPLOAD_BYTES = int(os.getenv("DLP_DASHBOARD_MAX_UPLOAD_BYTES", str(25 * 1024 * 1024)))

# Thư mục log audit (khớp dlp/audit_logger.py).
LOG_DIR = Path(os.getenv("DLP_LOG_DIR", str(fe.PROJECT_ROOT / "logs")))

# File rule (khớp dlp/rule_engine.py — cùng config/rules.yaml chia sẻ với dlp-service).
RULES_PATH = fe.PROJECT_ROOT / "config" / "rules.yaml"
# File từ khoá STATIC_TERM (khớp dlp/dlp_engine.py FileTermProvider).
TERMS_PATH = fe.PROJECT_ROOT / "config" / "terms.txt"
VALID_ACTIONS = ("log", "redact", "block")

# Entity LUÔN phát hiện được, không phụ thuộc danh sách Presidio:
#   STATIC_TERM    ← FlashText (config/terms.txt)
#   CONFIDENTIAL_* ← lớp hash/fingerprint (chạy trên mọi file)
_ALWAYS_ON_ENTITIES = (
    "STATIC_TERM",
    "CONFIDENTIAL_FILE_HASH",
    "CONFIDENTIAL_DOCUMENT_FINGERPRINT",
)
# Default KHỚP dlp/dlp_engine.py. Dashboard đọc CÙNG env DLP_PRESIDIO_ENTITIES nên
# tập "đã có detector" luôn khớp engine thật → cảnh báo chính xác.
_DEFAULT_PRESIDIO_ENTITIES = (
    "EMAIL_ADDRESS,PHONE_NUMBER,CREDIT_CARD,IP_ADDRESS,URL,"
    "VN_CCCD,VN_PHONE,VN_TAX_CODE,VN_PASSPORT,"
    "VN_BANK_ACCOUNT,VN_LICENSE_PLATE,VN_BHYT"
)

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


# ── Endpoints: rules.yaml editor ─────────────────────────────────────────────────
#
# Dashboard chia sẻ volume config/ với dlp-service, và rule_engine đọc lại
# rules.yaml mỗi request (so sánh mtime). Vì vậy ghi file ở đây → DLP TỰ
# hot-reload ở request kế tiếp, KHÔNG cần restart. Ghi nguyên tử để không để
# lại file dở nếu lỗi giữa chừng.

class RuleItem(BaseModel):
    entity: str
    enabled: bool = True
    action: str = "redact"
    alert: bool = True
    note: str = ""


class RulesPayload(BaseModel):
    rules: List[RuleItem]


def _atomic_write_text(path: Path, text: str) -> None:
    """Ghi text nguyên tử: temp CÙNG thư mục → flush → fsync → os.replace."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise


def _load_rules() -> List[Dict]:
    """Đọc rules.yaml → list rule chuẩn hoá (thiếu/hỏng → [])."""
    if not RULES_PATH.exists():
        return []
    try:
        with RULES_PATH.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    except (yaml.YAMLError, OSError):
        return []
    out: List[Dict] = []
    for r in (data.get("rules", []) or []):
        entity = str(r.get("entity", "")).strip()
        if not entity:
            continue
        out.append({
            "entity":  entity,
            "enabled": bool(r.get("enabled", True)),
            "action":  str(r.get("action", "redact")),
            "alert":   bool(r.get("alert", True)),
            "note":    str(r.get("note", "")),
        })
    return out


_RULES_HEADER = (
    "# config/rules.yaml — được quản lý qua Admin Dashboard.\n"
    "# action: log | redact | block. Mạnh nhất thắng: block > redact > log.\n"
    "# LƯU Ý: file/ảnh chứa PII LUÔN bị block bất kể action (binary không redact giữa chừng được).\n"
)


def _save_rules(rules: List[Dict]) -> None:
    """Ghi list rule xuống rules.yaml (atomic), giữ thứ tự field cho dễ đọc."""
    ordered = [
        {
            "entity":  r["entity"],
            "enabled": r["enabled"],
            "action":  r["action"],
            "alert":   r["alert"],
            "note":    r.get("note", ""),
        }
        for r in rules
    ]
    body = yaml.safe_dump(
        {"rules": ordered},
        allow_unicode=True, sort_keys=False, default_flow_style=False,
    )
    _atomic_write_text(RULES_PATH, _RULES_HEADER + "\n" + body)


def _known_entities() -> List[str]:
    """
    Tập entity engine THỰC SỰ phát hiện được. Rule cho entity NGOÀI tập này sẽ
    trơ (rule_engine chỉ tra action cho entity xuất hiện trong stats.pii_types).
    = DLP_PRESIDIO_ENTITIES (Presidio + VN recognizers) + lớp luôn-bật.
    """
    raw = os.getenv("DLP_PRESIDIO_ENTITIES", _DEFAULT_PRESIDIO_ENTITIES)
    presidio = [e.strip() for e in raw.split(",") if e.strip()]
    out: List[str] = []
    for e in [*presidio, *_ALWAYS_ON_ENTITIES]:
        if e not in out:
            out.append(e)
    return out


@app.get("/api/rules")
def get_rules(_: bool = Depends(require_auth)) -> Dict:
    """Trả về rule hiện tại + action hợp lệ + tập entity có detector (để UI cảnh báo)."""
    return {
        "rules": _load_rules(),
        "actions": list(VALID_ACTIONS),
        "known_entities": _known_entities(),
    }


@app.put("/api/rules")
def put_rules(payload: RulesPayload, _: bool = Depends(require_auth)) -> Dict:
    """
    Ghi đè rules.yaml bằng danh sách rule mới.

    Validate: entity không rỗng & không trùng; action ∈ {log, redact, block}.
    Ghi nguyên tử → dlp-service hot-reload ở request kế tiếp (không restart).
    """
    seen = set()
    cleaned: List[Dict] = []
    for r in payload.rules:
        entity = r.entity.strip()
        if not entity:
            raise HTTPException(status_code=400, detail="Có rule thiếu entity")
        if entity in seen:
            raise HTTPException(status_code=400, detail=f"Entity bị trùng: {entity}")
        seen.add(entity)
        if r.action not in VALID_ACTIONS:
            raise HTTPException(
                status_code=400,
                detail=f"Action không hợp lệ '{r.action}' (chỉ: {', '.join(VALID_ACTIONS)})",
            )
        cleaned.append({
            "entity":  entity,
            "enabled": bool(r.enabled),
            "action":  r.action,
            "alert":   bool(r.alert),
            "note":    r.note or "",
        })
    _save_rules(cleaned)
    return {"status": "ok", "count": len(cleaned)}


# ── Endpoints: terms.txt editor (từ khoá STATIC_TERM) ────────────────────────────
#
# terms.txt là nguồn của tầng FlashText → mỗi từ khoá khớp CHÍNH XÁC (không phân
# biệt hoa thường) sinh entity STATIC_TERM. dlp-service hot-reload theo mtime nên
# ghi file ở đây có hiệu lực ngay (không restart). Ghi nguyên tử.

class TermsPayload(BaseModel):
    terms: List[str]


def _load_terms() -> List[str]:
    """Đọc terms.txt → list từ khoá (bỏ dòng trống / chú thích #, loại trùng)."""
    if not TERMS_PATH.exists():
        return []
    try:
        lines = TERMS_PATH.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out: List[str] = []
    seen = set()
    for line in lines:
        t = line.strip()
        if not t or t.startswith("#"):
            continue
        key = t.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(t)
    return out


_TERMS_HEADER = (
    "# config/terms.txt — từ khoá nội bộ (STATIC_TERM), quản lý qua Admin Dashboard.\n"
    "# Mỗi dòng 1 từ khoá; khớp CHÍNH XÁC, không phân biệt hoa thường (FlashText).\n"
    "# Hành động do rule STATIC_TERM trong rules.yaml quyết định.\n"
)


def _save_terms(terms: List[str]) -> int:
    """Ghi terms.txt (atomic): strip, bỏ trống/chú thích, loại trùng (case-insensitive)."""
    cleaned: List[str] = []
    seen = set()
    for t in terms:
        s = str(t).strip()
        if not s or s.startswith("#"):
            continue
        key = s.lower()
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(s)
    body = "\n".join(cleaned)
    _atomic_write_text(TERMS_PATH, _TERMS_HEADER + "\n" + (body + "\n" if body else ""))
    return len(cleaned)


@app.get("/api/terms")
def get_terms(_: bool = Depends(require_auth)) -> Dict:
    """Liệt kê từ khoá STATIC_TERM hiện tại."""
    return {"terms": _load_terms()}


@app.put("/api/terms")
def put_terms(payload: TermsPayload, _: bool = Depends(require_auth)) -> Dict:
    """Ghi đè terms.txt bằng danh sách từ khoá mới (atomic → dlp-service hot-reload)."""
    n = _save_terms(payload.terms)
    return {"status": "ok", "count": n}


# ── Static frontend (mount cuối — sau khi mọi /api route đã đăng ký) ──────────────

if STATIC_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")


def main() -> None:
    import uvicorn
    uvicorn.run(app, host=HOST, port=PORT)


if __name__ == "__main__":
    main()
