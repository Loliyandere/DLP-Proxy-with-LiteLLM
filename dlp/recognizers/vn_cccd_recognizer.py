"""
dlp/recognizers/vn_cccd_recognizer.py
Căn cước công dân / CMND Việt Nam
"""
import re

from presidio_analyzer import Pattern, PatternRecognizer


class VnCCCDRecognizer(PatternRecognizer):
    """
    Nhận diện:
    - CCCD 12 số (từ 2021)
    - CMND 9 số (cũ)

    QUAN TRỌNG — chịu dấu phân tách: số CCCD trên thẻ in theo NHÓM có khoảng
    trắng ("038 204 001 234") và OCR ảnh giữ nguyên các khoảng trắng đó (đôi khi
    còn gộp/tách lệch: "038 204001 234"). Regex 12 chữ số LIỀN sẽ KHÔNG khớp →
    bỏ sót. Vì vậy pattern cho phép dấu cách/chấm GIỮA các chữ số, rồi
    validate_result() bỏ dấu phân tách và kiểm TRA LẠI cấu trúc chặt (mã tỉnh
    001–096, chữ số thế kỷ/giới tính 0–3) để false-positive không tăng.
    """

    # Cấu trúc chặt sau khi đã BỎ dấu phân tách (dùng để validate):
    #   0 + mã tỉnh(001–096) + [0-3] + 8 chữ số = 12 chữ số.
    # Chữ số thứ 4 = mã thế kỷ + giới tính: 0=nam/1=nữ (TK20, 1900–1999),
    # 2=nam/3=nữ (TK21, 2000–2099). Trước đây chỉ nhận [12] nên bỏ sót nam-TK20
    # và nữ-TK21 (~một nửa dân số). [0-3] phủ trọn người đang sống, vẫn giữ
    # ràng buộc mã tỉnh + độ dài nên không tăng false-positive đáng kể.
    _STRICT_12 = re.compile(r"^0(?:0[1-9]|[1-8][0-9]|9[0-6])[0-3]\d{8}$")
    _STRICT_9  = re.compile(r"^0(?:0[1-9]|[1-8][0-9]|9[0-6])\d{6}$")
    _SEP       = re.compile(r"[ .]")

    PATTERNS = [
        Pattern(
            name="cccd_12_digit",
            # 12 chữ số, cho phép 1 dấu cách/chấm GIỮA các chữ số (in trên thẻ /
            # OCR). validate_result() lọc lại theo _STRICT_12.
            regex=r"\b0(?:[ .]?\d){11}\b",
            score=0.85,
        ),
        Pattern(
            name="cmnd_9_digit",
            # CMND 9 số KHÔNG có checksum → một dãy 9 số bất kỳ (mã tỉnh hợp lệ)
            # rất dễ trùng. Đặt score < ngưỡng 0.60 để pattern này CHỈ kích hoạt
            # khi có context word ("cmnd", "chứng minh nhân dân"…) cộng +0.35.
            regex=r"\b0(?:[ .]?\d){8}\b",
            score=0.4,
        ),
    ]

    CONTEXT = [
        "căn cước", "cccd", "cmnd", "chứng minh nhân dân",
        "citizen id", "identity card", "id card", "national id",
        "số định danh", "định danh cá nhân", "mã định danh","can cuoc","can cuoc cong dan"
    ]

    def __init__(self):
        super().__init__(
            supported_entity="VN_CCCD",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
        )

    def validate_result(self, pattern_text: str):
        """
        Bỏ dấu cách/chấm rồi kiểm cấu trúc chặt.
          - 12 số đúng cấu trúc  → True  (nâng điểm tối đa: có mã tỉnh + chữ số
                                   thế kỷ/giới tính nên rất ít trùng → tự tin chặn).
          - 9 số CMND đúng tỉnh  → None  (GIỮ NGUYÊN điểm 0.4 để vẫn phải có
                                   context mới vượt ngưỡng — KHÔNG nâng điểm, nếu
                                   không mọi dãy 9 số đầu 0 sẽ thành false-positive).
          - còn lại              → False (loại — dấu phân tách nới lỏng ở regex
                                   không được lọt số sai cấu trúc).
        """
        digits = self._SEP.sub("", pattern_text)
        if self._STRICT_12.match(digits):
            return True
        if self._STRICT_9.match(digits):
            return None
        return False
