"""
dlp/ocr_engine.py
-----------------
OCR cho ảnh — trích text trong hình để DLP scan PII (CCCD, thẻ ngân hàng,
ảnh chụp giấy tờ, screenshot…). Dùng EasyOCR (vi + en) để đọc tốt tiếng Việt
có dấu.

Thiết kế:
  - Import EasyOCR LAZY: nếu chưa cài (hoặc tắt qua DLP_OCR_ENABLED=false) thì
    extract_text_from_image() trả None → ảnh bị "skip" giống file không đọc được,
    proxy vẫn chạy (fail-open ở tầng extractor, KHÔNG phải tầng verdict).
  - Reader nặng (~vài giây khởi tạo + model torch) → khởi tạo MỘT lần, dùng lại,
    có lock cho đa luồng (gọi từ asyncio.to_thread).
  - Hàm là SYNCHRONOUS; phía gọi (dlp_service/app.py) bọc trong asyncio.to_thread
    để không chặn event loop.
"""

import io
import logging
import os
import threading
import time
from typing import List, Optional

logger = logging.getLogger("ai_dlp_proxy.ocr_engine")

# Bật/tắt OCR và chặn ảnh quá lớn (mặc định 25MB).
OCR_ENABLED   = os.getenv("DLP_OCR_ENABLED", "true").strip().lower() not in ("0", "false", "no")
OCR_MAX_BYTES = int(os.getenv("DLP_OCR_MAX_BYTES", str(25 * 1024 * 1024)))
OCR_LANGS     = [s.strip() for s in os.getenv("DLP_OCR_LANGS", "vi,en").split(",") if s.strip()]
# Chiều dài cạnh tối đa (px) trước khi OCR. Ảnh chụp điện thoại (4000×3000 ≈ 12MP)
# làm EasyOCR trên CPU NGỐN RAM tới mức bị OOM-kill → DLP service chết → gateway
# fail-closed chặn nhầm. Thu nhỏ về cạnh này (giữ tỷ lệ) để chặn OOM.
# LƯU Ý đánh đổi: thu nhỏ quá tay làm chữ NHỎ (vd CCCD chụp xa) mờ → OCR đọc sai
# → BỎ SÓT PII (false-negative — tệ với DLP). Vì vậy chọn cap khá cao (2560px ≈
# 5MP): đủ thấp để khỏi OOM, đủ cao để giữ khả năng đọc giấy tờ. Đổi lại scan có
# thể ~30-45s trên CPU → gateway phải để DLP_SCAN_TIMEOUT đủ rộng (mặc định 60s).
# 0 = không thu nhỏ.
OCR_MAX_DIM   = int(os.getenv("DLP_OCR_MAX_DIM", "2560"))

# ── DEBUG: ghi text OCR trích được ra file để soi khi ảnh gửi từ UI không bắt PII.
# Mặc định TẮT vì file này lưu RAW TEXT (có thể chứa PII). Bật:  DLP_OCR_DEBUG=true
# File nằm trong logs/ (đã mount ra host) → xem ở ./logs/ocr_debug.log.
OCR_DEBUG      = os.getenv("DLP_OCR_DEBUG", "false").strip().lower() in ("1", "true", "yes")
OCR_DEBUG_FILE = os.getenv("DLP_OCR_DEBUG_FILE", "/app/logs/ocr_debug.log")
_debug_lock    = threading.Lock()


def _debug_dump(filename: str, status: str, detail: str = "", text: Optional[str] = None) -> None:
    """Ghi 1 bản ghi debug (timestamp · file · status · detail · TEXT) nếu bật OCR_DEBUG."""
    if not OCR_DEBUG:
        return
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    block = [
        "=" * 70,
        f"[{ts}] file={filename!r} status={status}" + (f" {detail}" if detail else ""),
    ]
    if text is not None:
        block.append(f"--- extracted text ({len(text)} chars) ---")
        block.append(text)
    block.append("")
    try:
        with _debug_lock:
            os.makedirs(os.path.dirname(OCR_DEBUG_FILE) or ".", exist_ok=True)
            with open(OCR_DEBUG_FILE, "a", encoding="utf-8") as f:
                f.write("\n".join(block) + "\n")
    except Exception as e:  # debug must never break the scan path
        logger.warning(f"[OCR] debug dump failed: {e}")

_reader = None
_reader_lock = threading.Lock()
_reader_failed = False  # nếu khởi tạo lỗi 1 lần thì khỏi thử lại mỗi request


def _get_reader():
    """Khởi tạo (lazy) EasyOCR Reader singleton. Trả None nếu không dùng được."""
    global _reader, _reader_failed
    if _reader is not None or _reader_failed:
        return _reader
    with _reader_lock:
        if _reader is not None or _reader_failed:
            return _reader
        try:
            import easyocr  # heavy import (torch) — chỉ nạp khi thực sự cần
            logger.info(f"[OCR] Initializing EasyOCR reader langs={OCR_LANGS} (CPU)…")
            _reader = easyocr.Reader(OCR_LANGS, gpu=False)
            logger.info("[OCR] EasyOCR reader ready")
        except Exception as e:  # ImportError, model download fail, …
            _reader_failed = True
            logger.warning(f"[OCR] EasyOCR unavailable, images will not be OCR-scanned: {e}")
            _reader = None
    return _reader


def warmup() -> bool:
    """
    Khởi tạo trước EasyOCR Reader (gọi lúc service start) để request ẢNH ĐẦU TIÊN
    không phải gánh ~vài giây nạp torch+model — tránh vượt timeout của gateway.
    Trả True nếu reader sẵn sàng. Không raise (OCR là fail-open ở tầng extractor).
    """
    if not OCR_ENABLED:
        logger.info("[OCR] Disabled (DLP_OCR_ENABLED=false) — skip warmup")
        return False
    return _get_reader() is not None


def extract_text_from_image(content: bytes, filename: str = "image") -> Optional[str]:
    """
    Trích text từ bytes ảnh. Trả None khi tắt OCR / ảnh quá lớn / không đọc được /
    không có text. Mọi lỗi đều nuốt (fail-open ở extractor) — bytes ảnh vẫn được
    engine quét, chỉ là không có text nào.

    `filename` chỉ dùng để gắn nhãn trong file debug (DLP_OCR_DEBUG) — xem rõ ảnh
    nào ra text gì khi soi vì sao một ảnh không bắt được PII.
    """
    if not OCR_ENABLED:
        _debug_dump(filename, "SKIP_DISABLED", "DLP_OCR_ENABLED=false")
        return None
    if not content:
        _debug_dump(filename, "SKIP_EMPTY", "0 bytes")
        return None
    if len(content) > OCR_MAX_BYTES:
        logger.warning(f"[OCR] Image too large ({len(content)} bytes > {OCR_MAX_BYTES}), skip OCR")
        _debug_dump(filename, "SKIP_TOO_LARGE", f"{len(content)} bytes > {OCR_MAX_BYTES}")
        return None

    reader = _get_reader()
    if reader is None:
        _debug_dump(filename, "SKIP_NO_READER", "EasyOCR reader unavailable (import/model error)")
        return None

    try:
        import numpy as np
        from PIL import Image

        img = Image.open(io.BytesIO(content)).convert("RGB")
        orig_size = img.size
        downscale = ""
        # Thu nhỏ ảnh quá lớn TRƯỚC khi OCR: chặn OOM và giảm độ trễ. Dùng
        # thumbnail() (in-place, giữ tỷ lệ) — chỉ thu nhỏ, không phóng to.
        if OCR_MAX_DIM > 0 and max(img.size) > OCR_MAX_DIM:
            img.thumbnail((OCR_MAX_DIM, OCR_MAX_DIM), Image.LANCZOS)
            downscale = f" downscaled→{img.size}"
            logger.info(f"[OCR] Downscaled image {orig_size} → {img.size} (max dim {OCR_MAX_DIM})")
        arr = np.array(img)
        # detail=0 → chỉ trả text; paragraph=True → gộp dòng gần nhau.
        lines: List[str] = reader.readtext(arr, detail=0, paragraph=True)
        text = "\n".join(s for s in lines if s and s.strip()).strip()
        meta = f"size={orig_size}{downscale} lines={len(lines)}"
        if not text:
            _debug_dump(filename, "NO_TEXT", meta + " (OCR đọc được 0 ký tự)")
            return None
        logger.info(f"[OCR] Extracted {len(text)} chars from image")
        _debug_dump(filename, "OK", meta, text=text)
        return text
    except Exception as e:
        logger.error(f"[OCR] OCR failed: {e}")
        _debug_dump(filename, "ERROR", repr(e))
        return None
