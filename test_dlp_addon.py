"""
test_dlp_addon.py
-----------------
Regression tests for the DLP addon — focused on the Claude file-upload path
that broke repeatedly:

  1. is_file_upload_endpoint()  — /api/organizations guard (files/upload/docs)
  2. _is_binary_mime()          — file-vs-text-field classification
  3. scan_multipart()           — the bug chain:
        - mixed-case multipart boundary must still parse
        - file part WITHOUT a filed `filename=` (Claude sends PDFs this way)
        - Content-Disposition returned as a Header object, not str
        - real DOCX / XLSX extraction + sensitive-content detection
  4. redact_prompt_fields()     — recursive prompt-key scanning

Run inside the proxy container (has mitmproxy, presidio, spacy, docx, openpyxl):

    docker cp test_dlp_addon.py ai-dlp-proxy:/app/
    docker exec ai-dlp-proxy python3 /app/test_dlp_addon.py
"""

import asyncio
import io

import addons.dlp_addon as addon


# ── Silence mitmproxy ctx logging outside the proxy runtime ────────────────────
class _DummyLog:
    def info(self, *a, **k):  pass
    def warn(self, *a, **k):  pass
    def debug(self, *a, **k): pass
    def error(self, *a, **k): pass

addon.ctx.log = _DummyLog()


# ── Tiny assertion harness ─────────────────────────────────────────────────────
_passed = 0
_failed = 0

def check(name: str, condition: bool, detail: str = ""):
    global _passed, _failed
    if condition:
        _passed += 1
        print(f"  PASS  {name}")
    else:
        _failed += 1
        print(f"  FAIL  {name}  {detail}")


# ── Multipart body builder (RFC 2046, CRLF line endings) ───────────────────────
def build_multipart(parts, boundary: str) -> bytes:
    crlf = b"\r\n"
    out = b""
    for p in parts:
        out += b"--" + boundary.encode() + crlf
        for k, v in p["headers"]:
            out += k.encode() + b": " + v.encode() + crlf
        out += crlf + p["body"] + crlf
    out += b"--" + boundary.encode() + b"--" + crlf
    return out


def make_docx_bytes(text: str) -> bytes:
    from docx import Document
    doc = Document()
    doc.add_paragraph(text)
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def make_xlsx_bytes(values) -> bytes:
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    for i, v in enumerate(values, start=1):
        ws.cell(row=i, column=1, value=v)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# ── Pure-function tests ────────────────────────────────────────────────────────
def test_is_file_upload_endpoint():
    print("\n[is_file_upload_endpoint]")
    should_match = [
        "/backend-api/files",
        "/backend-anon/files",
        "/api/convert_document",
        "/api/files",
        "/v1/files",
        "/api/organizations/82011c6c/files",
        "/api/organizations/82011c6c/files/abc",
        "/api/organizations/82011c6c/upload",
        "/api/organizations/82011c6c/projects/x/docs",
    ]
    should_not = [
        "/api/organizations/82011c6c/conversations",
        "/api/organizations/82011c6c/chat_conversations/x/completion",
        "/api/organizations/82011c6c/members",
        "/api/organizations/82011c6c/billing",
        "/api/organizations/82011c6c/invites",
        "/api/account_profile",
    ]
    for p in should_match:
        check(f"match {p}", addon.is_file_upload_endpoint(p) is True)
    for p in should_not:
        check(f"skip  {p}", addon.is_file_upload_endpoint(p) is False)


def test_is_binary_mime():
    print("\n[_is_binary_mime]")
    check("application/pdf -> file",  addon._is_binary_mime("application/pdf") is True)
    check("docx -> file", addon._is_binary_mime(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document") is True)
    check("octet-stream -> file", addon._is_binary_mime("application/octet-stream") is True)
    check("text/plain -> field",   addon._is_binary_mime("text/plain") is False)
    check("application/json -> field", addon._is_binary_mime("application/json") is False)
    check("multipart wrapper -> field", addon._is_binary_mime("multipart/form-data") is False)
    check("empty -> field", addon._is_binary_mime("") is False)


def test_is_prompt_key():
    print("\n[is_prompt_key]")
    check("prompt", addon.is_prompt_key("prompt") is True)
    check("content", addon.is_prompt_key("content") is True)
    check("Text (case-insensitive)", addon.is_prompt_key("Text") is True)
    check("random -> no", addon.is_prompt_key("metadata") is False)


# ── scan_multipart tests (the regression core) ─────────────────────────────────
async def test_multipart_textfile_with_filename():
    print("\n[scan_multipart] text file WITH filename, mixed-case boundary")
    boundary = "----WebKitFormBoundaryAbC123XyZ"   # deliberately mixed case
    body = build_multipart([
        {"headers": [
            ("Content-Disposition", 'form-data; name="file"; filename="note.txt"'),
            ("Content-Type", "text/plain"),
        ], "body": b"This document mentions Project Phoenix internally."},
    ], boundary)
    ct = f"multipart/form-data; boundary={boundary}"
    _, stats, infected = await addon.scan_multipart(body, ct)
    check("STATIC_TERM detected", stats["pii_types"].get("STATIC_TERM", 0) >= 1, str(stats["pii_types"]))
    check("one infected file", len(infected) == 1, str(infected))


async def test_multipart_file_without_filename():
    print("\n[scan_multipart] file part WITHOUT filename (Claude-style)")
    boundary = "----WebKitFormBoundaryNoFileName99"
    # No filename= in disposition; classified as file purely by Content-Type.
    body = build_multipart([
        {"headers": [
            ("Content-Disposition", 'form-data; name="file"'),
            ("Content-Type", "application/octet-stream"),
        ], "body": b"super_secret_token=abc and Project Phoenix roadmap"},
    ], boundary)
    ct = f"multipart/form-data; boundary={boundary}"
    _, stats, infected = await addon.scan_multipart(body, ct)
    check("STATIC_TERM detected (no filename)", stats["pii_types"].get("STATIC_TERM", 0) >= 1, str(stats["pii_types"]))
    check("infected file recorded", len(infected) == 1, str(infected))


async def test_multipart_real_docx():
    print("\n[scan_multipart] real DOCX extraction")
    boundary = "----BoundaryDocx"
    docx = make_docx_bytes("Quarterly plan for Project Phoenix is confidential.")
    body = build_multipart([
        {"headers": [
            ("Content-Disposition", 'form-data; name="file"; filename="plan.docx"'),
            ("Content-Type",
             "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        ], "body": docx},
    ], boundary)
    ct = f"multipart/form-data; boundary={boundary}"
    _, stats, infected = await addon.scan_multipart(body, ct)
    check("DOCX STATIC_TERM detected", stats["pii_types"].get("STATIC_TERM", 0) >= 1, str(stats["pii_types"]))


async def test_multipart_real_xlsx_creditcard():
    print("\n[scan_multipart] real XLSX with credit card (Presidio ML)")
    boundary = "----BoundaryXlsx"
    xlsx = make_xlsx_bytes(["Customer card on file", "4111111111111111"])
    body = build_multipart([
        {"headers": [
            ("Content-Disposition", 'form-data; name="file"; filename="cards.xlsx"'),
            ("Content-Type",
             "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        ], "body": xlsx},
    ], boundary)
    ct = f"multipart/form-data; boundary={boundary}"
    _, stats, infected = await addon.scan_multipart(body, ct)
    check("CREDIT_CARD detected in xlsx", stats["pii_types"].get("CREDIT_CARD", 0) >= 1, str(stats["pii_types"]))


async def test_multipart_clean_file():
    print("\n[scan_multipart] clean file -> no detection")
    boundary = "----BoundaryClean"
    body = build_multipart([
        {"headers": [
            ("Content-Disposition", 'form-data; name="file"; filename="hello.txt"'),
            ("Content-Type", "text/plain"),
        ], "body": b"Just a friendly hello, nothing sensitive here."},
    ], boundary)
    ct = f"multipart/form-data; boundary={boundary}"
    _, stats, infected = await addon.scan_multipart(body, ct)
    check("no detection on clean file", not addon.has_detection(stats), str(stats["pii_types"]))
    check("no infected files", len(infected) == 0, str(infected))


async def test_multipart_prompt_field():
    print("\n[scan_multipart] text prompt field is scanned")
    boundary = "----BoundaryPrompt"
    body = build_multipart([
        {"headers": [
            ("Content-Disposition", 'form-data; name="prompt"'),
        ], "body": "Email me at alice@example.com about Project Phoenix".encode()},
    ], boundary)
    ct = f"multipart/form-data; boundary={boundary}"
    _, stats, infected = await addon.scan_multipart(body, ct)
    check("EMAIL or STATIC_TERM from prompt field",
          stats["pii_types"].get("EMAIL_ADDRESS", 0) >= 1
          or stats["pii_types"].get("STATIC_TERM", 0) >= 1,
          str(stats["pii_types"]))


# ── redact_prompt_fields tests ─────────────────────────────────────────────────
async def test_redact_prompt_fields_nested():
    print("\n[redact_prompt_fields] nested Anthropic-style messages")
    data = {
        "model": "claude",
        "messages": [
            {"role": "user", "content": "My token is super_secret_token please"},
        ],
        "metadata": {"ignore": "super_secret_token in non-prompt key"},
    }
    redacted, stats = await addon.redact_prompt_fields(data)
    check("STATIC_TERM found under content", stats["pii_types"].get("STATIC_TERM", 0) >= 1, str(stats["pii_types"]))
    # The content string should be redacted; the metadata one untouched.
    content = redacted["messages"][0]["content"]
    check("content redacted", "super_secret_token" not in content, content)
    check("non-prompt key untouched", "super_secret_token" in redacted["metadata"]["ignore"])


# ── Runner ─────────────────────────────────────────────────────────────────────
async def main():
    test_is_file_upload_endpoint()
    test_is_binary_mime()
    test_is_prompt_key()

    await test_multipart_textfile_with_filename()
    await test_multipart_file_without_filename()
    await test_multipart_real_docx()
    await test_multipart_real_xlsx_creditcard()
    await test_multipart_clean_file()
    await test_multipart_prompt_field()
    await test_redact_prompt_fields_nested()

    print("\n" + "=" * 50)
    print(f"  RESULT: {_passed} passed, {_failed} failed")
    print("=" * 50)
    return 1 if _failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
