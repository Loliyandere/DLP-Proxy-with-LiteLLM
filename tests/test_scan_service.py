"""
tests/test_scan_service.py
--------------------------
Tests for the DLP Service `POST /scan` — the three demo scenarios:

  (a) clean prompt / file   → allow
  (b) PII                    → redact (email) or block (CCCD, credit card)
  (c) confidential file      → block (enrolled exact hash or fingerprint)

These exercise the SAME detection engine the gateway calls in production; the
guardrail hook and the front door are thin clients of this endpoint.

Run:  pytest tests/test_scan_service.py -v
"""

import base64

import pytest
from fastapi.testclient import TestClient

from dlp import fingerprint_engine as fe
import dlp_service.app as svc

VN_DOC = (
    "Đây là tài liệu mật nội bộ của công ty về kế hoạch kinh doanh quý bốn. "
    "Doanh thu dự kiến tăng trưởng hai mươi phần trăm so với cùng kỳ năm trước. "
    "Thông tin này tuyệt đối không được chia sẻ ra bên ngoài tổ chức dưới mọi hình thức."
)


@pytest.fixture
def client(tmp_path, monkeypatch):
    # Redirect confidential config + audit logs to tmp so tests never touch real
    # data. confidential_scan reads these module paths at call time, so patching
    # the fingerprint_engine attributes is enough.
    monkeypatch.setattr(fe, "HASHES_PATH", tmp_path / "confidential_hashes.json")
    monkeypatch.setattr(fe, "FINGERPRINTS_PATH", tmp_path / "document_fingerprints.json")
    monkeypatch.setattr("dlp.audit_logger.LOG_DIR", tmp_path / "logs")
    return TestClient(svc.app)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


# ── (a) clean ──────────────────────────────────────────────────────────────────

def test_clean_text_allows(client):
    r = client.post("/scan", json={"text": "Xin chào, hôm nay trời đẹp quá."})
    assert r.status_code == 200
    j = r.json()
    assert j["verdict"] == "allow"
    assert j["redacted_text"] is None
    assert j["pii_types"] == {}


def test_clean_file_allows(client):
    blob = b"just a harmless note with nothing sensitive in it"
    r = client.post("/scan", json={
        "files": [{"filename": "note.txt", "content_b64": _b64(blob), "mime": "text/plain"}],
        "context": {"source": "files"},
    })
    assert r.json()["verdict"] == "allow"


# ── (b) PII in text ────────────────────────────────────────────────────────────

def test_email_redacts(client):
    r = client.post("/scan", json={"text": "liên hệ nhanvien@congty.vn nhé"})
    j = r.json()
    assert j["verdict"] == "redact"
    assert j["redacted_text"] is not None
    assert "nhanvien@congty.vn" not in j["redacted_text"]
    assert "EMAIL_ADDRESS" in j["pii_types"]


def test_cccd_blocks(client):
    # 079201234567: 079 = mã tỉnh TP.HCM, hợp lệ theo recognizer VN_CCCD.
    r = client.post("/scan", json={"text": "CCCD của tôi là 079201234567, giúp tôi với"})
    j = r.json()
    assert j["verdict"] == "block"
    assert j["redacted_text"] is None
    assert "VN_CCCD" in j["pii_types"]


def test_credit_card_blocks(client):
    r = client.post("/scan", json={"text": "số thẻ 4111 1111 1111 1111"})
    j = r.json()
    assert j["verdict"] == "block"
    assert "CREDIT_CARD" in j["pii_types"]


# ── PII inside a FILE always blocks (cannot redact a binary mid-flight) ─────────

def test_pii_inside_file_blocks(client):
    blob = "Số thẻ tín dụng 4111 1111 1111 1111 trong tài liệu".encode("utf-8")
    r = client.post("/scan", json={
        "files": [{"filename": "leak.txt", "content_b64": _b64(blob), "mime": "text/plain"}],
        "context": {"source": "files"},
    })
    assert r.json()["verdict"] == "block"


# ── (c) confidential file ──────────────────────────────────────────────────────

def test_file_blocked_by_exact_hash(client):
    # Binary blob with no extractable text — only the hash layer can catch it.
    blob = b"\x00\x01\x02BINARY-NO-TEXT\xff\xfe" * 50
    fe.save_hashes({"files": [
        fe.build_hash_entry(fe.sha256_bytes(blob), "scan.pdf", "Hồ sơ mật", "high", "block")
    ]})
    r = client.post("/scan", json={
        "files": [{"filename": "scan.pdf", "content_b64": _b64(blob), "mime": "application/pdf"}],
        "context": {"source": "files"},
    })
    j = r.json()
    assert j["verdict"] == "block"
    assert fe.ENTITY_FILE_HASH in j["pii_types"]
    assert j["infected_files"][0]["label"] == "Hồ sơ mật"


def test_file_blocked_by_fingerprint_when_modified(client):
    fp = fe.fingerprint_text(VN_DOC, 5)
    fe.save_fingerprints({"documents": [
        fe.build_document_entry("Kế hoạch KD", "kd.txt", fp, "high", "block", 0.35, 5)
    ]})
    # A lightly edited copy must still match by containment.
    modified = ("Ghi chú nội bộ. " + VN_DOC + " Tuyệt mật.").encode("utf-8")
    r = client.post("/scan", json={
        "files": [{"filename": "ke_hoach.txt", "content_b64": _b64(modified), "mime": "text/plain"}],
        "context": {"source": "files"},
    })
    j = r.json()
    assert j["verdict"] == "block"
    assert fe.ENTITY_FINGERPRINT in j["pii_types"]


# ── health ─────────────────────────────────────────────────────────────────────

def test_health(client):
    assert client.get("/health").json()["status"] == "ok"
