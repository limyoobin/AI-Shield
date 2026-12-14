"""Local Windows notifications with a basename and up to two masked findings."""
import argparse
import json
import ntpath
import os
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

from ai_shield.shared import BASE_DIR

_TITLES = {
    "security": "다운로드에서 보안 위험이 발견됐습니다",
    "blocked": "차단 기준에 해당하는 다운로드입니다",
    "context": "다운로드한 문서의 문맥을 확인해 주세요",
    "word_hidden": "Word 숨김 글씨를 확인해 주세요",
    "unreadable": "다운로드한 파일의 화면을 검토해 주세요",
    "mail_link": "한글 문서의 메일 수신처를 확인해 주세요",
    "test": "AI Shield 시험 알림입니다",
}
_SHORT_TITLES = {"security": "보안 확인", "blocked": "전달 차단", "context": "문맥 확인",
                 "word_hidden": "숨김 글씨", "unreadable": "판독 미완료", "mail_link": "수신처 확인"}
_DISABLED = {"disabled_by_user", "disabled_for_app", "disabled_by_policy", "unavailable", "failed"}
_SUCCESS = {"Register": "registered", "Status": "enabled", "Show": "accepted", "History": "recorded"}


def _payload(kind, filename, evidence=()):
    if not isinstance(kind, str) or kind not in _TITLES or not isinstance(filename, str):
        raise ValueError("Unknown notification or filename type")
    if kind == "test":
        return {"title": _TITLES[kind], "message": "다운로드 검사 알림을 받을 수 있습니다."}
    from ai_shield.core.content_security import DLPMasker
    name = ntpath.basename(filename)
    name = "".join(" " if unicodedata.category(ch).startswith("C") else ch for ch in name)
    name = " ".join(name.split())
    name = DLPMasker().inspect(name)["sanitized_text"]
    if name in {".", ".."}:
        name = ""
    if len(name) > 100:
        name = name[:70] + "…" + name[-29:]
    if evidence:
        from ai_shield.watch.download_evidence import validate_evidence
        items = [item for item in validate_evidence(evidence) if item["kind"] not in {"word_hidden", "hidden_private"}]
        if items:
            title = f"{_SHORT_TITLES[kind]} · {name}" if name else _TITLES[kind]
            lines = [f'{item["label"]} · “{item["quote"]}”' for item in items]
            payload = {"title": title, "message": lines[0]}
            if len(lines) == 2:
                payload["detail"] = lines[1]
            return payload
    message = "다운로드 검사에서 결과를 확인하세요."
    if kind == "unreadable":
        message = "화면 속 글자를 충분히 확인하지 못했습니다. 알림을 열어 검사 범위를 확인하세요."
    elif kind == "word_hidden":
        message = "문서에 숨김 서식이 있습니다. 알림을 열어 해당 구절을 확인하세요."
    elif kind == "mail_link":
        message = "본문에서 메일 작성 링크를 찾았습니다. 원본을 사용하기 전에 수신처를 확인해 주세요."
    return {"title": _TITLES[kind], "message": (name + "\n" if name else "") + message}


def _native(mode, payload, *, diagnostics=False):
    if os.name != "nt":
        return "unavailable"
    system = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    powershell = system / "System32/WindowsPowerShell/v1.0/powershell.exe"
    helper = Path(__file__).resolve().with_name("windows_alerts.ps1")
    try:
        result = subprocess.run(
            [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned",
             "-File", str(helper), "-Mode", mode],
            input=json.dumps(payload, ensure_ascii=True).encode("ascii"), stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, shell=False, check=True,
            timeout=15 if mode == "Register" else 6, creationflags=subprocess.CREATE_NO_WINDOW)
        state = result.stdout.decode("ascii").strip()
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return "failed"
    if mode == "Status" and state == "ready_for_first_request":
        return state
    if diagnostics and re.fullmatch(r"failed:0x[0-9A-F]{8}", state):
        return state
    return state if state == _SUCCESS[mode] or state in _DISABLED or (mode == "History" and state == "absent") else "failed"


def register_notifications():
    return _native("Register", {"launcher": str(BASE_DIR / "desktop_start.py"),
                                "python": str(Path(sys.executable).with_name("pythonw.exe"))})


def notification_status():
    return _native("Status", {})


def send_download_alert(kind, filename="", evidence=(), *, review_id=None):
    payload = _payload(kind, filename, evidence)
    if kind != "test" and isinstance(review_id, str) and re.fullmatch(r"[a-f0-9]{32}", review_id):
        payload["review_id"] = review_id
    return _native("Show", payload)


def _navigation_payload(finding):
    from ai_shield.web.navigation_policy import BRAND_LABELS
    code = finding.get("code") if isinstance(finding, dict) else None
    brand = finding.get("brand") if isinstance(finding, dict) else None
    if code == "BRAND_IMPERSONATION" and isinstance(brand, str) and brand in BRAND_LABELS:
        topic = "brand"
        title = f"Firefox · {brand} 사칭 의심"
        message = "주소에서 사칭 징후가 발견됐습니다. 비밀번호나 인증번호를 입력하기 전에 공식 앱이나 저장한 북마크로 확인하세요."
    elif code == "URL_USERINFO":
        topic = "authority"
        title = "Firefox · 실제 접속 주소 확인"
        message = "주소에 사용자 정보가 포함돼 접속할 사이트를 혼동할 수 있습니다. 로그인 전에 주소를 확인하세요."
    elif code == "HTTP_INSECURE":
        topic = "http"
        title = "Firefox · 암호화되지 않은 연결"
        message = "HTTP로 접속했습니다. 이 연결에서는 비밀번호나 결제 정보를 입력하지 마세요."
    else:
        raise ValueError("Unknown web warning")
    return {"view": "web", "topic": topic, "title": title, "message": message}


def send_navigation_alert(finding):
    return _native("Show", _navigation_payload(finding))


def notification_recorded(kind, filename="", evidence=()):
    """Verify this exact message in AI Shield's own Windows notification history."""
    return _native("History", _payload(kind, filename, evidence)) == "recorded"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--register", action="store_true")
    group.add_argument("--status", action="store_true")
    group.add_argument("--diagnose-test", action="store_true",
                       help="Send one local test notification and show the Windows HRESULT on failure.")
    args = parser.parse_args()
    if args.diagnose_test:
        state = _native("Show", _payload("test", ""), diagnostics=True)
    elif args.register:
        state = register_notifications()
    else:
        state = _native("Status", {}, diagnostics=True)
    print(state)
    raise SystemExit(0 if state in {"registered", "enabled", "ready_for_first_request", "accepted"} else 1)
