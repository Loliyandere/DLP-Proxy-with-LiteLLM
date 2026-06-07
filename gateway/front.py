"""
gateway/front.py
----------------
The THIN front door of the AI gateway (port 4000).  It is the single base_url
the client points at, and it does exactly two things:

  1. POST /v1/files  →  the file chokepoint.
        LiteLLM guardrails do not reliably run on file uploads, and once a file
        is uploaded the chat request only carries a file_id (bytes gone).  So we
        intercept the upload HERE, read the raw bytes, send them to the DLP
        Service (/scan) and:
            block → return 403 (the bytes never reach LiteLLM/OpenAI),
            allow → forward the ORIGINAL multipart body to LiteLLM unchanged.
        Fail-closed: if DLP is unreachable, the upload is blocked.

  2. everything else → transparent streaming pass-through to LiteLLM (:4111),
        where the chat guardrail (litellm_hooks.dlp_guardrail) scans prompt text.

This process holds NO DLP logic of its own — it only forwards bytes to /scan and
obeys the verdict.  Gateway and DLP stay in separate processes, talking HTTP.

Bind 0.0.0.0:4000 so the client machine can reach it.  In production this is the
ONLY port employees may use to reach an LLM; an egress firewall must block all
other outbound AI traffic (see README).
"""

import base64
import email.parser
import logging
import os
from contextlib import asynccontextmanager
from typing import Dict, List

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.background import BackgroundTask

logger = logging.getLogger("ai_dlp_proxy.gateway")

HOST = os.getenv("GATEWAY_HOST", "0.0.0.0")
PORT = int(os.getenv("GATEWAY_PORT", "4000"))

LITELLM_URL      = os.getenv("LITELLM_URL", "http://localhost:4111").rstrip("/")
DLP_SCAN_URL     = os.getenv("DLP_SCAN_URL", "http://localhost:8000/scan")
# Generous default: image OCR can take a while on CPU and the scan is fail-closed,
# so too tight a timeout would falsely block clean uploaded images. A high-res
# photo downscaled to DLP_OCR_MAX_DIM (~5MP) can take 30–45s on CPU, so 60s leaves
# headroom; raise both knobs together for very large/dense images.
DLP_SCAN_TIMEOUT = float(os.getenv("DLP_SCAN_TIMEOUT", "60.0"))
DLP_FAIL_MODE    = os.getenv("DLP_FAIL_MODE", "closed").strip().lower()

# Hop-by-hop headers must not be forwarded verbatim (RFC 7230 §6.1).
_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    # One shared upstream client.  timeout=None: chat completions can stream for
    # a long time; the DLP call below uses its own short timeout.
    app.state.client = httpx.AsyncClient(timeout=None)
    try:
        yield
    finally:
        await app.state.client.aclose()


app = FastAPI(title="AI DLP Gateway (front door)", lifespan=lifespan)


# ── DLP call (fail-closed) ──────────────────────────────────────────────────────

async def _scan_files(files: List[Dict], *, client_ip: str = "") -> Dict:
    """POST file bytes to the DLP Service. Block on any error if fail-closed."""
    payload = {
        "text": None,
        "files": files,
        "context": {
            "source": "files",
            "host": "gateway-front",
            "path": "/v1/files",
            "method": "POST",
            "client_ip": client_ip,
        },
    }
    try:
        async with httpx.AsyncClient(timeout=DLP_SCAN_TIMEOUT) as c:
            resp = await c.post(DLP_SCAN_URL, json=payload)
        if resp.status_code != 200:
            logger.error(f"[Gateway] DLP /scan returned {resp.status_code}: {resp.text[:200]}")
            return _fail_verdict()
        return resp.json()
    except Exception as e:
        logger.error(f"[Gateway] DLP /scan unreachable: {e!r} — fail-{DLP_FAIL_MODE}")
        return _fail_verdict()


def _fail_verdict() -> Dict:
    if DLP_FAIL_MODE == "open":
        return {"verdict": "allow", "pii_types": {}, "infected_files": [],
                "event_id": None, "_dlp_error": True}
    return {"verdict": "block", "pii_types": {"DLP_SERVICE_UNAVAILABLE": 1},
            "infected_files": [], "event_id": None, "_dlp_error": True}


# ── Multipart file extraction ───────────────────────────────────────────────────

def _extract_files(body: bytes, content_type: str) -> List[Dict]:
    """
    Pull every file part out of a multipart/form-data body as
    {filename, content_b64, mime}.  Plain text form fields (e.g. "purpose") are
    ignored — only parts with a filename or a binary content-type are treated as
    files.  Returns [] for a non-multipart body.
    """
    if "multipart/form-data" not in content_type.lower():
        return []
    files: List[Dict] = []
    raw_msg = b"Content-Type: " + content_type.encode() + b"\r\n\r\n" + body
    msg = email.parser.BytesParser().parsebytes(raw_msg)
    for part in msg.walk():
        disposition = str(part.get("Content-Disposition") or "")
        part_mime = (part.get_content_type() or "").lower()
        has_filename = "filename=" in disposition
        is_file = has_filename or _is_binary_mime(part_mime)
        if not is_file:
            continue
        payload = part.get_payload(decode=True)
        if not payload:
            continue
        filename = part.get_filename() or "upload.bin"
        files.append({
            "filename": filename,
            "content_b64": base64.b64encode(payload).decode("ascii"),
            "mime": part_mime,
        })
    return files


def _is_binary_mime(mime: str) -> bool:
    if not mime:
        return False
    non_file = ("text/plain", "application/json", "application/x-www-form-urlencoded")
    if mime in non_file or mime.startswith("multipart/"):
        return False
    return True


# ── Endpoints ───────────────────────────────────────────────────────────────────

@app.get("/health")
async def health() -> Dict:
    return {"status": "ok", "service": "ai-dlp-gateway-front", "upstream": LITELLM_URL}


@app.post("/v1/files")
async def files_chokepoint(request: Request):
    """Scan uploaded bytes BEFORE they reach LiteLLM/the provider."""
    body = await request.body()
    content_type = request.headers.get("content-type", "")
    client_ip = request.client.host if request.client else ""

    files = _extract_files(body, content_type)
    if files:
        result = await _scan_files(files, client_ip=client_ip)
        if result.get("verdict") == "block":
            if result.get("_dlp_error"):
                message = ("🚫 Tải lên bị CHẶN: dịch vụ DLP không phản hồi nên hệ "
                           "thống chặn theo chính sách an toàn (fail-closed).")
            else:
                labels = ", ".join(
                    f.get("label") or f.get("filename", "?")
                    for f in result.get("infected_files", [])
                ) or "thông tin nhạy cảm / tài liệu mật"
                message = (f"🚫 Tải lên bị CHẶN bởi AI DLP: tệp khớp {labels}. "
                           f"Tệp không được gửi tới nhà cung cấp AI.")
            logger.warning(f"[Gateway] BLOCK /v1/files: {result.get('pii_types')}")
            return JSONResponse(
                status_code=403,
                content={
                    "error": {
                        "type": "blocked_by_ai_dlp",
                        "message": message,
                        "pii_types": result.get("pii_types", {}),
                        "infected_files": result.get("infected_files", []),
                        "event_id": result.get("event_id"),
                    }
                },
            )

    # Clean (or no file parts) → forward the ORIGINAL body to LiteLLM unchanged
    # (preserving the multipart boundary exactly).
    return await _forward(request, body)


@app.api_route(
    "/{full_path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
)
async def passthrough(full_path: str, request: Request):
    """Transparent streaming proxy for everything except /v1/files."""
    body = await request.body()
    return await _forward(request, body, stream=True)


# ── Forwarding helpers ──────────────────────────────────────────────────────────

def _forward_headers(request: Request) -> Dict[str, str]:
    # Preserve the client's Host header so LiteLLM builds redirects / UI URLs
    # against the public front door (e.g. localhost:4000) instead of its internal
    # name (litellm:4111), which the browser can't resolve. httpx still connects
    # to LITELLM_URL — the Host header is only metadata, not the connection target.
    return {
        k: v for k, v in request.headers.items()
        if k.lower() not in _HOP_BY_HOP and k.lower() != "content-length"
    }


def _response_headers(upstream: httpx.Response) -> Dict[str, str]:
    return {
        k: v for k, v in upstream.headers.items()
        if k.lower() not in _HOP_BY_HOP and k.lower() != "content-length"
    }


async def _forward(request: Request, body: bytes, *, stream: bool = False) -> Response:
    """Forward a request to LiteLLM. stream=True streams the response back (SSE)."""
    client: httpx.AsyncClient = request.app.state.client
    # request.url.path already carries the full path (/v1/chat/completions,
    # /v1/files, /v1/models, …) for both the chokepoint and the catch-all.
    url = f"{LITELLM_URL}{request.url.path}"

    req = client.build_request(
        request.method,
        url,
        headers=_forward_headers(request),
        params=request.query_params,
        content=body,
    )
    try:
        upstream = await client.send(req, stream=True)
    except httpx.ConnectError as e:
        logger.error(f"[Gateway] cannot reach LiteLLM at {LITELLM_URL}: {e!r}")
        return JSONResponse(
            status_code=502,
            content={"error": {"type": "gateway_upstream_unreachable",
                               "message": "Không kết nối được tới LiteLLM gateway."}},
        )

    if stream:
        return StreamingResponse(
            upstream.aiter_raw(),
            status_code=upstream.status_code,
            headers=_response_headers(upstream),
            background=BackgroundTask(upstream.aclose),
        )
    # Buffered (file upload forward): read fully, then close.
    content = await upstream.aread()
    await upstream.aclose()
    return Response(
        content=content,
        status_code=upstream.status_code,
        headers=_response_headers(upstream),
    )


def main() -> None:
    import uvicorn
    uvicorn.run(app, host=HOST, port=PORT)


if __name__ == "__main__":
    main()
