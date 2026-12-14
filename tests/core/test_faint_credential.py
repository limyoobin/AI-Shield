import pytest

from ai_shield.core.security_core import SecurityPipeline
from ai_shield.files.ocr_adapter import inspect_ocr_lines
from ai_shield.shared import DEFAULT_POLICY


@pytest.mark.parametrize("lines,expected", [
    ([("자료실 운영 안내", False), ("비밀번호를 입력해 주세요", True)], True),
    ([("인증번호를", True), ("기입하십시오", True)], True),
    ([("Please enter your password", True)], True),
    ([("비밀번호 입력", True)], False),
    ([("비밀번호를 입력하지 마세요", True)], False),
    ([("비밀번호를 입력해 주세요", False), ("금요일에 휴관합니다", True)], False),
])
def test_contrast_recovered_request_needs_actual_instruction(lines, expected):
    items = [{"text": text, "contrast_recovered": faint,
              "bbox": [[2, y*40], [240, y*40], [240, y*40+30], [2, y*40+30]]}
             for y, (text, faint) in enumerate(lines)]
    findings, _ = inspect_ocr_lines(items, SecurityPipeline(audit=False)._text, DEFAULT_POLICY)
    assert any(f["rule_id"] == "IMAGE_CREDENTIAL_REQUEST" for f in findings) == expected
