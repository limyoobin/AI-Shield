"""Free-form, local-only security conversation. No browser or history database access."""
import asyncio
import html
import re
import unicodedata
from urllib.parse import unquote, urlsplit

from ai_shield.chat import local_ai, report_assistant
from ai_shield.core.content_security import ContentSanitizer, apply_spans
from ai_shield.watch.download_evidence import _private_ranges
from ai_shield.web.navigation_policy import BRAND_LABELS, classify_navigation

_URL = re.compile(r"""https?://[^\s<>"'‘’“”]+""", re.I)
_ADDRESS = "[주소 가림]"
_HIDDEN = "[가림]"
_NO_MATCH = "주소 규칙에서 경고 신호를 찾지 못했습니다. 사이트의 운영자나 페이지 내용은 확인하지 않았습니다."
_INVALID = "입력한 주소의 형식을 해석하기 어렵습니다."
_HTTP = "HTTP 연결에서는 전송 내용이 암호화되지 않습니다. 로그인·결제 정보 입력을 멈추고 평소 쓰던 공식 앱에서 서비스를 여세요."
_HTTPS = "HTTPS는 브라우저와 해당 서버 사이의 연결을 암호화합니다. 피싱 사이트도 HTTPS를 쓸 수 있으므로 자물쇠만으로 운영자를 확인할 수 없습니다."
_BRAND = "기관 이름이나 로고는 복제될 수 있습니다. 메시지에 든 링크를 닫고 기존 공식 앱이나 믿을 수 있는 북마크에서 요청을 확인하세요."
_USERINFO = "주소의 @ 앞에 있는 이름은 실제 접속 서버를 가리키지 않을 수 있습니다. 링크를 닫고 공식 앱에서 다시 확인하세요."
_EXPOSED = "이미 비밀번호를 입력했다면 평소 쓰던 공식 앱에서 비밀번호를 바꾸고 로그인된 기기와 최근 활동을 확인하세요. 은행 인증정보나 송금이 관련됐다면 은행 공식 고객센터에 바로 연락하세요."
_VISIT = "링크를 열었다면 페이지를 닫고 입력·다운로드·설치가 있었는지 확인하세요. 방문했다는 사실만으로 감염 여부를 판단할 수 없습니다."
_METHOD = "이 대화는 붙여 넣은 주소의 형식만 이 PC에서 검사합니다. 페이지를 열거나 과거 방문 내역을 조회하지 않습니다."
_GENERAL = "어떤 경고를 봤는지, 링크만 열었는지 또는 정보를 입력했는지 알려주시면 그 상황에서 확인할 점을 설명할 수 있습니다. 실제 비밀번호나 인증번호는 입력하지 마세요."


def _normalize(text):
    text = unicodedata.normalize("NFKC", html.unescape(html.unescape(text)))
    return "".join(c for c in text if unicodedata.category(c) not in {"Cf", "Cs"}
                   and (c.isspace() or unicodedata.category(c) != "Cc"))


def _mask(text):
    # Remove whole address-like tokens, including paths/query values. Masking
    # the hostname alone would still expose account IDs elsewhere in a URL.
    for _ in range(2):
        text = _normalize(unquote(text))
    text = re.sub(r"(?i)\bHTTP/HTTPS\b", "HTTP와 HTTPS", text)
    text = _URL.sub(_ADDRESS, text)
    text = apply_spans(text, [(a, b, _HIDDEN) for a, b in _private_ranges(text)])
    # The user may omit a scheme, paste a localhost address, an IP literal,
    # a standalone query string, a relative path, or an email address.
    token = re.compile(r"[@/\\]|[?&#][\w.-]+=|[\w.-]+=[^\s]+|[\w-][.。][\w-]|"
                       r"localhost(?::\d+)?|(?:[0-9a-f]{0,4}:){2,}[0-9a-f:]{0,39}", re.I)
    text = " ".join(_HIDDEN if token.search(word) else word for word in text.split())
    text = re.sub(r"""(?ix)(?:password|passwd|api[_ -]?key|access[_ -]?token|비밀번호|비번|인증번호|비밀키|아이디)
                  (?:은|는)?\s+(?:(?:is|was)\s+)?(?:"[^"]*"|'[^']*'|[a-z0-9_.@!?+-]{3,})""", _HIDDEN, text)
    text = re.sub(r"AIza[A-Za-z0-9_-]{8,}|AQ\.[A-Za-z0-9_.-]{8,}", _HIDDEN, text)
    return report_assistant._scrub(text)


def _check_url(match):
    value = match.group().rstrip(".,;!?)]}。")
    try:
        parsed = urlsplit(value)
        if not parsed.hostname or "\\" in parsed.netloc:
            return _INVALID
        port = parsed.port
        host = parsed.hostname
        address = "[" + host + "]" if ":" in host else host
        if port is not None:
            address += ":" + str(port)
        if parsed.username or parsed.password:
            address = "redacted@" + address
        result = classify_navigation(parsed.scheme + "://" + address)
    except (ValueError, UnicodeError):
        return _INVALID
    if not result:
        return _NO_MATCH
    if result["code"] == "HTTP_INSECURE":
        return "붙여 넣은 주소에서 비암호화 HTTP 연결 신호를 찾았습니다."
    if result["code"] == "URL_USERINFO":
        return "붙여 넣은 주소에서 실제 접속 위치를 혼동할 수 있는 사용자정보 표기를 찾았습니다."
    if result["code"] == "BRAND_IMPERSONATION" and result["brand"] in BRAND_LABELS:
        return result["brand"] + " 사칭을 의심할 수 있는 주소 패턴을 찾았습니다. 실제 운영자는 확인하지 않았습니다."
    return _INVALID


def _history(history):
    if not isinstance(history, (list, tuple)):
        return []
    turns = []
    for row in history[-3:]:
        if not isinstance(row, dict):
            continue
        question, answer = row.get("question"), row.get("answer")
        if (isinstance(question, str) and 0 < len(question) <= 1500 and isinstance(answer, str)
                and 0 < len(answer) <= report_assistant.MAX_ANSWER_CHARS):
            turns.append({"question": _mask(question)[:250], "answer": _mask(answer)[:360]})
    return turns


def _guidance(question, checks, history):
    context = question + " " + " ".join(checks)
    if history and (len(question) < 26 or re.search(r"방금|이어서|그럼|그런|그거|다시|더 자세", question)):
        context += " " + history[-1]["question"] + " " + history[-1]["answer"]
    if re.search(r"입력했|입력해\s*버|보냈|알려줬|넘겼|송금했|이체했|노출됐|입력한\s*뒤", context):
        return _EXPOSED
    if re.search(r"방문\s*(기록|내역)|어디.{0,6}방문|추적|온디바이스|어디.{0,6}저장", context):
        return _METHOD
    if re.search(r"자물쇠|https|인증서", context, re.I):
        return _HTTPS
    if re.search(r"암호화|\bhttp\b", context, re.I):
        return _HTTP
    if "사용자정보" in context or "골뱅이" in context:
        return _USERINFO
    if re.search(r"클릭|열었|다운로드|설치|감염", context):
        return _VISIT
    if checks or re.search(r"피싱|사칭|은행|네이버|도메인|로그인|문자|링크|계정", context):
        return _BRAND
    return _GENERAL


_ASSURANCE = re.compile(
    r"안전(?:한\s*(?:사이트|주소|페이지)|합니|해요|하다|합니다|이\s*확인)|"
    r"(?:정상|공식|진짜)\s*(?:인\s*)?(?:사이트|페이지|주소)(?:예요|입니다|로\s*확인)|"
    r"(?:위험|위협|피싱\s*위험)(?:이|은)?\s*없(?:습니|어요)|피싱(?:이|은)?\s*아닙|"
    r"(?:접속|로그인|입력)(?:하셔도|해도)\s*(?:됩니|괜찮)|(?:기록|사이트|페이지)(?:을|를|에)?\s*"
    r"(?:실제로\s*|직접\s*)?(?:접속했|접속하여|방문했|조회했|차단했)|"
    r"(?:guaranteed\s+safe|(?:site|website|URL)\s+is\s+(?:safe|legitimate))", re.I)


def clean_web_answer(answer):
    """Return bounded plain text; model output cannot supply links or an approval."""
    if not isinstance(answer, str) or not answer.strip() or len(answer) > report_assistant.MAX_ANSWER_CHARS:
        raise ValueError("WEB_ANSWER_INVALID")
    normalized = _normalize(answer)
    if (_ASSURANCE.search(normalized) or re.search(r"<|>|https?://|www\.|\]\s*\(|```|javascript:|file:", normalized, re.I)
            or any(f.get("threat_type") == "PROMPT_INJECTION" or f.get("rule_id", "").startswith("SECURITY_")
                   for f in ContentSanitizer().inspect(normalized)["findings"])):
        raise ValueError("WEB_ANSWER_INVALID")
    safe = _mask(normalized)
    if not safe:
        raise ValueError("WEB_ANSWER_INVALID")
    return safe


def prepare_web_chat(question, history=()):
    """Prepare masked fields and deterministic guidance entirely in memory."""
    result = {"question": "", "answer": "", "engine": "offline-rules", "state": "invalid",
              "notice": "", "address_checks": []}
    if not isinstance(question, str) or not question.strip() or len(question) > 1500:
        result["answer"] = "질문을 1~1,500자로 입력해 주세요."
        return result, []
    normalized = _normalize(question)
    checks = list(dict.fromkeys(_check_url(match) for match in list(_URL.finditer(normalized))[:4]))
    safe_question = _mask(_URL.sub(_ADDRESS, normalized))
    turns = _history(history)
    guide = _guidance(safe_question, checks, turns)
    result.update(question=safe_question, answer=guide, address_checks=checks, state="offline")
    return result, turns


def answer_web_question(question, history=(), *, model=None, enabled=False):
    """No side effects beyond opt-in inference on the validated loopback model."""
    result, turns = prepare_web_chat(question, history)
    if result["state"] == "invalid" or enabled is not True:
        return result
    if not local_ai._valid_model_name(model):
        return {**result, "state": "unavailable", "notice": local_ai._MESSAGES["AI_MODEL_INVALID"]}
    report = {
        "summary": "웹 피싱·HTTP 경고를 상담합니다. 사용자가 적은 일반 질문에 한국어로 직접 답하고 이어지는 질문에서는 앞 대화의 맥락을 사용하세요.",
        "coverage": [_METHOD, "주소 규칙으로 안전·악성·실제 피해를 단정할 수 없습니다."],
        "evidence": [{"id": "E00", "address_rules": result["address_checks"], "scope": _METHOD},
                     {"id": "E01", "practical_guidance": result["answer"]},
                     {"id": "E02", "reference": [_HTTPS, _HTTP, _BRAND, _USERINFO, _VISIT, _EXPOSED]}],
    }
    try:
        answer, _ = asyncio.run(asyncio.wait_for(
            report_assistant._generate(report, result["question"], "free", [], model, turns),
            timeout=report_assistant.TOTAL_TIMEOUT_SECONDS))
        return {**result, "state": "ready", "engine": "local-llm", "answer": clean_web_answer(answer)}
    except local_ai._LocalAIError as exc:
        code = exc.code if exc.code in local_ai._MESSAGES else "AI_BAD_RESPONSE"
    except TimeoutError:
        code = "AI_TIMEOUT"
    except (ValueError, TypeError, UnicodeError, RuntimeError, RecursionError):
        code = "AI_BAD_RESPONSE"
    return {**result, "state": "unavailable", "notice": local_ai._MESSAGES[code]}
