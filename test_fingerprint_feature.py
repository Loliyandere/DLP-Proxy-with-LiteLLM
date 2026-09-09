"""
test_fingerprint_feature.py
---------------------------
Pytest suite cho tính năng document fingerprinting + confidential file hash.

Phủ:
  - sha256 exact match
  - sinh shingle / fingerprint
  - chuẩn hoá tiếng Việt (GIỮ dấu, áp NFC)
  - containment, kể cả "text bị sửa nhẹ" vẫn >= 0.35
  - load/save config nguyên tử (round-trip + KHÔNG để lại temp residue)
  - dashboard preview + enroll
  - upload bị chặn bởi CONFIDENTIAL_FILE_HASH (kể cả khi không trích được text)
  - upload bị chặn bởi CONFIDENTIAL_DOCUMENT_FINGERPRINT (qua addon upload path)

Chạy:  pytest test_fingerprint_feature.py -v
"""

import asyncio
import unicodedata

import pytest

from dlp import fingerprint_engine as fe


# ── Mẫu tiếng Việt có dấu, đủ dài để sinh nhiều shingle ───────────────────────
VN_DOC = (
    "Đây là tài liệu mật nội bộ của công ty về kế hoạch kinh doanh quý bốn. "
    "Doanh thu dự kiến tăng trưởng hai mươi phần trăm so với cùng kỳ năm trước. "
    "Thông tin này tuyệt đối không được chia sẻ ra bên ngoài tổ chức dưới mọi hình thức."
)


# ── Redirect config storage sang tmp cho mọi test ─────────────────────────────
@pytest.fixture
def tmp_config(tmp_path, monkeypatch):
    hashes = tmp_path / "confidential_hashes.json"
    fps    = tmp_path / "document_fingerprints.json"
    monkeypatch.setattr(fe, "HASHES_PATH", hashes)
    monkeypatch.setattr(fe, "FINGERPRINTS_PATH", fps)
    return {"dir": tmp_path, "hashes": hashes, "fps": fps}


# ── 1. SHA256 exact ────────────────────────────────────────────────────────────
def test_sha256_bytes_known_vector():
    # sha256("hello") — vector chuẩn
    assert fe.sha256_bytes(b"hello") == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )

def test_sha256_bytes_differs():
    assert fe.sha256_bytes(b"a") != fe.sha256_bytes(b"b")


# ── 2. Sinh shingle / fingerprint ─────────────────────────────────────────────
def test_generate_shingles_window():
    s = fe.generate_shingles("a b c d e f", 5)
    assert s == ["a b c d e", "b c d e f"]

def test_generate_shingles_short_returns_single():
    # ít hơn n từ → đúng MỘT shingle gồm toàn bộ
    assert fe.generate_shingles("a b c", 5) == ["a b c"]

def test_generate_shingles_empty():
    assert fe.generate_shingles("", 5) == []

def test_fingerprint_text_is_set_of_sha256():
    fp = fe.fingerprint_text(VN_DOC, 5)
    assert isinstance(fp, set) and len(fp) > 0
    for h in fp:
        assert len(h) == 64 and all(c in "0123456789abcdef" for c in h)


# ── 3. Chuẩn hoá tiếng Việt: GIỮ dấu, áp NFC ──────────────────────────────────
def test_normalize_preserves_vietnamese_accents():
    n = fe.normalize_text("Tài Liệu MẬT của Công Ty")
    # dấu vẫn còn (không bị strip thành a/e/o trơn)
    assert "à" in n and "ệ" in n and "ậ" in n
    assert "tài liệu mật" in n

def test_normalize_applies_nfc():
    # input ở dạng phân rã (NFD) → output phải là NFC
    decomposed = unicodedata.normalize("NFD", "tài liệu")
    n = fe.normalize_text(decomposed)
    assert n == unicodedata.normalize("NFC", n)

def test_normalize_strips_punct_and_collapses_ws():
    n = fe.normalize_text("  Xin   chào!!!  Số: 123.  ")
    assert n == "xin chào số 123"

def test_normalize_lowercases_unicode():
    assert fe.normalize_text("ĐÂY LÀ MẬT") == "đây là mật"


# ── 4. Containment (KHÔNG phải Jaccard) ───────────────────────────────────────
def test_containment_empty_stored_is_zero():
    assert fe.containment_score(set(), {"a", "b"}) == 0.0

def test_containment_full_subset():
    stored = {"a", "b", "c", "d"}
    candidate = stored | {"x", "y", "z", "w", "v"}  # chứa toàn bộ stored + nhiễu
    # Jaccard sẽ thấp; containment phải = 1.0
    assert fe.containment_score(stored, candidate) == 1.0

def test_containment_slightly_modified_stays_above_threshold():
    original = VN_DOC
    # Sửa nhẹ: thêm 1 câu, đổi vài từ nhỏ ở đầu
    modified = (
        "Lưu ý nội bộ. " + original.replace("hai mươi phần trăm", "khoảng hai mươi phần trăm")
        + " Vui lòng giữ bí mật."
    )
    A = fe.fingerprint_text(original, 5)
    B = fe.fingerprint_text(modified, 5)
    score = fe.containment_score(A, B)
    assert score >= 0.35, f"containment {score} < 0.35"

def test_match_document_and_match_any():
    fp = fe.fingerprint_text(VN_DOC, 5)
    doc = fe.build_document_entry("Kế hoạch KD", "kd.txt", fp, threshold=0.35, shingle_size=5)
    # ứng viên giống hệt → score 1.0, khớp
    m = fe.match_document(fp, doc)
    assert m is not None
    assert m["entity_type"] == fe.ENTITY_FINGERPRINT
    assert m["score"] == 1.0
    assert m["action"] == "block"
    # match_any chọn doc điểm cao nhất
    best = fe.match_any(fp, [doc])
    assert best is not None and best["id"] == doc["id"]

def test_match_document_below_threshold_returns_none():
    fp_doc = fe.fingerprint_text(VN_DOC, 5)
    doc = fe.build_document_entry("X", "x.txt", fp_doc, threshold=0.35, shingle_size=5)
    unrelated = fe.fingerprint_text("hôm nay trời đẹp tôi đi dạo công viên ăn kem", 5)
    assert fe.match_document(unrelated, doc) is None


# ── 5. Load/Save nguyên tử + round-trip + không temp residue ──────────────────
def test_hashes_roundtrip_and_no_temp_residue(tmp_config):
    data = fe.load_hashes()                      # file chưa có → {"files": []}
    assert data == {"files": []}
    entry = fe.build_hash_entry(fe.sha256_bytes(b"x"), "x.pdf", "Secret")
    data["files"].append(entry)
    fe.save_hashes(data)
    again = fe.load_hashes()
    assert again["files"][0]["sha256"] == entry["sha256"]
    # không còn temp file (.confidential_hashes.json.*.tmp)
    residue = list(tmp_config["dir"].glob(".*tmp")) + list(tmp_config["dir"].glob("*.tmp"))
    assert residue == [], f"temp residue: {residue}"

def test_fingerprints_roundtrip_and_no_temp_residue(tmp_config):
    assert fe.load_fingerprints() == {"documents": []}
    fp = fe.fingerprint_text(VN_DOC, 5)
    doc = fe.build_document_entry("Doc", "d.txt", fp)
    data = fe.load_fingerprints()
    data["documents"].append(doc)
    fe.save_fingerprints(data)
    again = fe.load_fingerprints()
    assert again["documents"][0]["id"] == doc["id"]
    assert len(again["documents"][0]["fingerprints"]["original"]) == len(fp)
    residue = list(tmp_config["dir"].glob("*.tmp"))
    assert residue == []

def test_missing_file_returns_empty(tmp_config):
    assert fe.load_hashes()["files"] == []
    assert fe.load_fingerprints()["documents"] == []


# ── 6. Dashboard preview + enroll ─────────────────────────────────────────────
@pytest.fixture
def client(tmp_config):
    from starlette.testclient import TestClient
    from dashboard.app import app
    return TestClient(app)

def test_dashboard_health(client):
    assert client.get("/api/health").json()["status"] == "ok"

def test_dashboard_preview_saves_nothing(client, tmp_config):
    files = {"file": ("plan.txt", VN_DOC.encode("utf-8"), "text/plain")}
    r = client.post("/api/confidential/preview", files=files)
    assert r.status_code == 200
    pv = r.json()
    assert pv["filename"] == "plan.txt"
    assert pv["char_count"] > 0
    assert pv["shingle_count"] > 0
    assert pv["fingerprintable"] is True
    assert len(pv["sha256_prefix"]) == 16
    # preview KHÔNG ghi gì
    assert fe.load_hashes()["files"] == []
    assert fe.load_fingerprints()["documents"] == []

def test_dashboard_enroll_writes_both(client, tmp_config):
    files = {"file": ("plan.txt", VN_DOC.encode("utf-8"), "text/plain")}
    data = {"label": "Kế hoạch KD", "severity": "high", "action": "block",
            "threshold": "0.35", "shingle_size": "5"}
    r = client.post("/api/confidential/enroll", files=files, data=data)
    assert r.status_code == 200
    added = r.json()["added"]
    assert added["hash"] and added["hash"] != "exists"
    assert added["fingerprint"] and added["fingerprint"] != "exists"
    # đã ghi xuống config tmp
    assert len(fe.load_hashes()["files"]) == 1
    assert len(fe.load_fingerprints()["documents"]) == 1
    # liệt kê + xoá
    assert client.get("/api/confidential/hashes").json()["count"] == 1
    fid = fe.load_fingerprints()["documents"][0]["id"]
    assert client.delete(f"/api/confidential/fingerprints/{fid}").status_code == 200
    assert fe.load_fingerprints()["documents"] == []

def test_dashboard_enroll_dedup(client, tmp_config):
    files = {"file": ("plan.txt", VN_DOC.encode("utf-8"), "text/plain")}
    data = {"label": "X", "severity": "high", "action": "block",
            "threshold": "0.35", "shingle_size": "5"}
    client.post("/api/confidential/enroll", files=files, data=data)
    r2 = client.post("/api/confidential/enroll",
                     files={"file": ("plan.txt", VN_DOC.encode("utf-8"), "text/plain")}, data=data)
    assert r2.json()["added"]["hash"] == "exists"

def test_dashboard_delete_unknown_404(client, tmp_config):
    assert client.delete("/api/confidential/hashes/nope").status_code == 404


# ── 7+8. Confidential layer chặn (qua dlp.confidential_scan — KHÔNG mitmproxy) ─
# Logic phát hiện y hệt addon cũ, nay nằm trong dlp/confidential_scan.py và được
# DLP Service (/scan) gọi. Multipart parsing chuyển sang gateway/front.py.
from dlp import confidential_scan as cs
from dlp.rule_engine import rule_engine


def test_confidential_blocked_by_file_hash_even_without_text(tmp_config):
    # Bytes nhị phân KHÔNG trích được text (giả lập PDF scan ảnh).
    blob = b"\x00\x01\x02BINARY-NO-TEXT\xff\xfe" * 50
    sha = fe.sha256_bytes(blob)
    fe.save_hashes({"files": [
        fe.build_hash_entry(sha, "scan.pdf", "Hồ sơ mật scan", "high", "block")
    ]})

    stats = asyncio.run(cs.scan_confidential_file(blob, "scan.pdf"))
    assert stats is not None
    assert fe.ENTITY_FILE_HASH in stats["pii_types"]
    assert rule_engine.get_effective_action(stats) == "block"
    assert stats["infected_files"][0]["label"] == "Hồ sơ mật scan"


def test_confidential_blocked_by_fingerprint_when_modified(tmp_config):
    # Enroll fingerprint của tài liệu mật.
    fp = fe.fingerprint_text(VN_DOC, 5)
    fe.save_fingerprints({"documents": [
        fe.build_document_entry("Kế hoạch KD", "kd.txt", fp,
                                "high", "block", 0.35, 5)
    ]})
    # Bản SỬA NHẸ vẫn phải khớp containment → block.
    modified = "Ghi chú. " + VN_DOC + " Tuyệt mật."

    stats = asyncio.run(cs.scan_confidential_file(modified.encode("utf-8"), "ke_hoach.txt"))
    assert stats is not None
    assert fe.ENTITY_FINGERPRINT in stats["pii_types"]
    assert rule_engine.get_effective_action(stats) == "block"
    assert stats["infected_files"][0]["entity"] == fe.ENTITY_FINGERPRINT


def test_confidential_blocked_by_exact_hash(tmp_config):
    file_bytes = VN_DOC.encode("utf-8")
    sha = fe.sha256_bytes(file_bytes)
    fe.save_hashes({"files": [fe.build_hash_entry(sha, "kd.txt", "Mật", "high", "block")]})

    stats = asyncio.run(cs.scan_confidential_file(file_bytes, "kd.txt"))
    assert stats is not None
    assert fe.ENTITY_FILE_HASH in stats["pii_types"]
    assert rule_engine.get_effective_action(stats) == "block"


def test_confidential_clean_not_blocked(tmp_config):
    # Không enroll gì → file sạch không bị confidential layer chặn.
    stats = asyncio.run(cs.scan_confidential_file(b"just a normal harmless file text", "hello.txt"))
    assert stats is None


# ── 9. Dán nội dung tài liệu mật vào Ô PROMPT (không upload file) ──────────────
# Trước đây luồng prompt text chỉ chạy Presidio + static terms, KHÔNG chạy
# fingerprint → copy-paste nguyên văn tài liệu mật vào prompt thì lọt. Nay
# dlp_service.scan() chạy scan_confidential_fingerprint trên req.text và FORCE
# block (giống đường file) vì fingerprint hit = cả document, không redact span.

def _patch_engine_no_pii(monkeypatch):
    """
    Import dlp_service.app với DLPEngine đã được STUB (redact = no-op).

    Lý do: DLPEngine() thật đọc config/terms.txt + nạp spaCy ngay lúc import; ở
    đây ta chỉ muốn kiểm tra phần WIRING fingerprint vào luồng prompt text, không
    cần Presidio. Stub trước khi import để engine global của app dùng bản nhẹ.
    """
    import sys
    import dlp.dlp_engine as de

    class _StubEngine:
        replacement_token = "[REDACTED]"

        def __init__(self, *a, **k):
            pass

        async def redact(self, text):
            return text, cs.empty_stats()

    monkeypatch.setattr(de, "DLPEngine", _StubEngine)
    sys.modules.pop("dlp_service.app", None)   # buộc import lại với engine stub
    from dlp_service import app as svc
    return svc


def test_pasted_confidential_text_in_prompt_is_blocked(tmp_config, monkeypatch):
    # Enroll fingerprint của tài liệu mật.
    fp = fe.fingerprint_text(VN_DOC, 5)
    fe.save_fingerprints({"documents": [
        fe.build_document_entry("Kế hoạch KD", "kd.txt", fp,
                                "high", "block", 0.35, 5)
    ]})
    svc = _patch_engine_no_pii(monkeypatch)

    # Người dùng DÁN (đã sửa nhẹ) nội dung tài liệu mật vào ô prompt.
    pasted = "Ghi chú nội bộ. " + VN_DOC + " Tuyệt mật."
    req = svc.ScanRequest(text=pasted, context=svc.ScanContext(source="chat"))
    resp = asyncio.run(svc.scan(req, svc.BackgroundTasks()))

    assert resp["verdict"] == "block"
    assert fe.ENTITY_FINGERPRINT in resp["pii_types"]
    assert resp["redacted_text"] is None            # block → KHÔNG cho text đi tiếp
    assert resp["infected_files"][0]["entity"] == fe.ENTITY_FINGERPRINT


def test_clean_prompt_text_not_blocked_by_fingerprint(tmp_config, monkeypatch):
    # Enroll tài liệu mật, nhưng prompt là nội dung KHÁC HẲN → không chặn.
    fp = fe.fingerprint_text(VN_DOC, 5)
    fe.save_fingerprints({"documents": [
        fe.build_document_entry("Kế hoạch KD", "kd.txt", fp,
                                "high", "block", 0.35, 5)
    ]})
    svc = _patch_engine_no_pii(monkeypatch)

    req = svc.ScanRequest(text="Hôm nay trời đẹp, mình đi ăn phở nhé.")
    resp = asyncio.run(svc.scan(req, svc.BackgroundTasks()))

    assert resp["verdict"] == "allow"
    assert fe.ENTITY_FINGERPRINT not in resp["pii_types"]
