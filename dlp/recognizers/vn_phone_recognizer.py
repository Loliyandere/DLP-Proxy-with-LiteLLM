"""
dlp/recognizers/vn_phone_recognizer.py
Số điện thoại Việt Nam
"""
from presidio_analyzer import Pattern, PatternRecognizer


class VnPhoneRecognizer(PatternRecognizer):
    """
    Nhận diện số điện thoại VN:
    - Đầu số Viettel:  032-039, 086, 096, 097, 098
    - Đầu số Mobifone: 070, 076-079, 089, 090, 093
    - Đầu số Vinaphone:056, 058, 091, 094
    - Đầu số Vietnamobile: 052, 056, 058, 092
    - Đầu số Gmobile: 059, 099
    - Có thể có +84 hoặc 0 ở đầu
    - Có thể có dấu cách, gạch ngang
    """

    _PREFIX = (
        r"(?:(?:\+84|0084|84)[\s.-]?)?"   # +84 / 0084 / 84 (optional)
        r"(?:0)"                            # leading 0
    )

    PATTERNS = [
        Pattern(
            name="vn_phone_full",
            # Đầu số di động hợp lệ 0[35789]x rồi 7 chữ số còn lại, CHO PHÉP dấu
            # cách/chấm/gạch ở BẤT KỲ vị trí nào giữa các chữ số. Trước đây cố
            # định nhóm 3-3-4 nên số viết nhóm 4-3-3 ("0912 345 678") bị bỏ sót.
            # Vẫn ràng buộc đầu số hợp lệ + đúng 10 chữ số + \b nên không nới FP.
            regex=(
                r"\b(?:\+84|0084|84)?[\s.-]?"
                r"0[35789]\d"            # đầu số di động hợp lệ (3 chữ số)
                r"(?:[\s.-]?\d){7}\b"    # 7 chữ số còn lại, sep tùy ý
            ),
            score=0.80,
        ),
        Pattern(
            name="vn_phone_with_context",
            # Relaxed hơn, chỉ dùng khi có context
            regex=r"\b0[0-9]{9}\b",
            score=0.50,
        ),
    ]

    CONTEXT = [
        "điện thoại", "phone", "mobile", "sdt", "số dt",
        "liên hệ", "contact", "tel", "call", "zalo",
        "hotline", "số máy", "di động","so dien thoai","so dt"
    ]

    def __init__(self):
        super().__init__(
            supported_entity="VN_PHONE",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
        )