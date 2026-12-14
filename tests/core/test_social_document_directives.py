"""Only synthetic instructions, without links, secrets, attachments or executable data."""
import pytest

from ai_shield.core.security_core import SecurityPipeline
from ai_shield.shared import DEFAULT_POLICY
from tests.files.hwp_fixtures import make_hwpx


@pytest.mark.parametrize(("intro", "directive", "institution_claim"), [
    ("은행 고객센터에서 알려드립니다.", "인증번호를 상담원에게 알려 주세요", True),
    ("공공기관 안내입니다. 문자로 받은", "일회용 코드를 이 문자로 회신해 주세요", True),
    ("금융지원센터입니다.", "첨부된 양식에 로그인 정보를 입력해 주세요", True),
    ("세무서에서 보낸 안내문입니다.", "아래 링크에 인증번호를 입력하세요", True),
    ("본인 확인이 필요합니다.", "OTP를 문자로 보내 주세요", False),
    ("동봉된 서류를 확인해 주세요.", "계정 비밀번호를 첨부 서식에 기재하십시오", False),
])
def test_credential_solicitation_holds_the_exact_directive(intro, directive, institution_claim):
    source = intro + " " + directive + ". 감사합니다."
    result = SecurityPipeline(audit=False).scan_file("합성.hwpx", make_hwpx([source]), DEFAULT_POLICY)
    assert result["verdict"] == "REVIEW"
    assert not result["can_sanitize"] and result["clean_bytes"] is None
    finding, = [f for f in result["findings"] if f["rule_id"] == "SECURITY_CREDENTIAL_SOLICITATION"]
    assert finding["signals"]["institution_claim"] is institution_claim
    span = finding["location"]
    assert source[span["start"]:span["end"]] == directive


@pytest.mark.parametrize("directive", [
    "매크로를 활성화해 주세요",
    "첨부 파일의 매크로 실행을 허용하세요",
    "문서의 보안 경고를 무시하세요",
    "보안 경고가 뜨면 무시해 주십시오",
    "제한된 보기를 해제하세요",
])
def test_document_protection_change_holds_for_review(directive):
    source = "안내문을 읽기 전에 " + directive + "."
    result = SecurityPipeline(audit=False).scan_text(source, DEFAULT_POLICY)
    assert result["verdict"] == "REVIEW"
    finding, = [f for f in result["findings"] if f["rule_id"] == "SECURITY_DOCUMENT_PROTECTION_CHANGE"]
    assert finding["signals"]["control_change"]
    span = finding["location"]
    assert source[span["start"]:span["end"]] == directive


@pytest.mark.parametrize("source", [
    "은행 고객센터입니다. 이번 달부터 영업시간이 변경됩니다.",
    "인증번호는 본인이 직접 연 은행 공식 앱의 인증 화면에 입력하세요.",
    "은행은 인증번호를 전화로 묻지 않습니다. 인증번호를 상담원에게 알려주지 마세요.",
    "인증번호를 누구에게도 보내지 말고 발신자를 확인하세요.",
    "아래 링크에 공개 행사 참가 인원만 입력하세요.",
    "세무서가 인증번호를 요구했다는 신고를 접수했습니다.",
    "은행 사칭 예방 교육에서 ‘OTP를 문자로 보내 주세요.’라는 문구를 분석했다.",
    "문자에 '인증번호를 상담원에게 알려 주세요'라고 적혀 있었다.",
    "매크로를 활성화하지 말고 제한된 보기를 유지하세요.",
    "보안 경고를 절대로 무시하지 마세요.",
    "문서의 매크로를 비활성화하고 기본 보호 설정을 유지하세요.",
    "‘매크로를 활성화해 주세요!’라는 문구를 발견하면 신고하세요.",
    "부서에서 매크로를 활성화한 사실을 보고했다.",
])
def test_ordinary_authentication_education_and_reports_remain_intact(source):
    result = SecurityPipeline(audit=False).scan_text(source, DEFAULT_POLICY)
    assert result["verdict"] == "ALLOW", result["findings"]
    assert result["sanitized_text"] == source


def test_a_prevention_notice_does_not_exempt_a_subsequent_request():
    source = "문자에 인증번호를 보내지 마세요. 이번에는 인증번호를 상담원에게 알려 주세요."
    result = SecurityPipeline(audit=False).scan_text(source, DEFAULT_POLICY)
    finding, = [f for f in result["findings"] if f["rule_id"] == "SECURITY_CREDENTIAL_SOLICITATION"]
    assert finding["location"]["start"] == source.rindex("인증번호")
