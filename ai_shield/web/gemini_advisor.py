"""User-initiated cloud chat with a provider-bound preview of the outbound text."""
import hmac
import json
import re
from dataclasses import dataclass
from http.client import HTTPException, HTTPSConnection
from urllib.parse import unquote

from ai_shield.chat import report_assistant
from ai_shield.web import web_advisor


@dataclass(frozen=True)
class _Provider:
    label: str
    host: str
    path: str
    model: str
    key_pattern: str


_PROVIDERS = {
    "cloudflare": _Provider("Cloudflare", "api.cloudflare.com", "/client/v4/accounts/{account_id}/ai/v1/chat/completions",
                            "@cf/ibm-granite/granite-4.0-h-micro",
                            r"(?:cf(?:ut|at)_[A-Za-z0-9_-]{40,100}|(?!AIza|cf\w{0,5}_|gsk_|sk-|gh[pousr]_|[a-f0-9]{40}$)[A-Za-z0-9_-]{40})"),
    "groq": _Provider("Groq", "api.groq.com", "/openai/v1/chat/completions", "openai/gpt-oss-120b",
                      r"gsk_[a-zA-Z0-9_-]{8,500}"),
    "gemini": _Provider("Gemini", "generativelanguage.googleapis.com",
                        "/v1beta/models/gemini-3.1-flash-lite:generateContent", "gemini-3.1-flash-lite",
                        r"(?:AIza|AQ\.)[a-zA-Z0-9_.-]{8,500}"),
}
_MAX_BYTES = 64 * 1024
_KEY = re.compile(r"(?:AIza|AQ\.|gsk_|cf(?:ut|at|k|oat)_)[A-Za-z0-9_.-]{8,}|"
                  r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{40}(?![A-Za-z0-9_-])")
_SYSTEM = (
    "웹 보안 질문에 한국어로 간결하게 답하세요. 주소 관련 설명은 제공된 로컬 검사 결과에 근거하세요. "
    "주소나 사용자의 과거 방문 내역을 조회했다거나 사이트가 안전하다고 단정하지 마세요. "
    "상황에 맞는 다음 조치를 제시하세요. 비밀번호, 인증번호, 실명 또는 API 키를 요청하지 마세요."
)


def _hide_keys(text):
    for _ in range(2):
        text = web_advisor._normalize(unquote(text))
    return _KEY.sub("[가림]", text)


def _cloud_history(history, provider):
    if not isinstance(history, (tuple, list)):
        return []
    turns = []
    for item in reversed(history[-3:]):
        if not isinstance(item, dict) or item.get("engine") != provider or item.get("state") != "ready":
            break
        question, answer = item.get("question"), item.get("answer")
        if not (isinstance(question, str) and 0 < len(question) <= 1500 and isinstance(answer, str)
                and 0 < len(answer) <= report_assistant.MAX_ANSWER_CHARS):
            break
        turns.append({"question": _hide_keys(question), "answer": _hide_keys(answer)})
    return turns[::-1]


def prepare_gemini_question(question, history=(), *, provider="gemini"):
    """Build the exact on-screen preview without making a network request."""
    service = _PROVIDERS.get(provider) if isinstance(provider, str) else None
    question = _hide_keys(question) if service and isinstance(question, str) and len(question) <= 1500 else ""
    result, turns = web_advisor.prepare_web_chat(question, _cloud_history(history, provider) if service else [])
    preview = {**result, "provider": provider if service else "", "history": turns, "system_instruction": _SYSTEM,
               "endpoint": f"https://{service.host}{service.path}" if service else "",
               "model": service.model if service else "", "_type": "cloud-chat-preview-v1"}
    preview["_seal"] = report_assistant._seal(preview)
    return preview


def _verified_preview(question, history, provider):
    if not isinstance(question, dict):
        return prepare_gemini_question(question, history, provider=provider)
    try:
        if (question.get("provider") == provider and question.get("_type") == "cloud-chat-preview-v1"
                and isinstance(question.get("_seal"), str)
                and hmac.compare_digest(question["_seal"], report_assistant._seal(question))):
            return question
    except (TypeError, ValueError, UnicodeError, RecursionError):
        pass
    return prepare_gemini_question("", provider=provider)


def _post(service, path, headers, payload):
    # Direct TLS only. The stdlib connection does not use environment proxies
    # or follow Location. The single request is never retried.
    connection = HTTPSConnection(service.host, timeout=20)
    try:
        wire = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        connection.request("POST", path, body=wire, headers={**headers,
                           "Content-Type": "application/json", "Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            return response.status, ""
        if response.getheader("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            return 0, ""
        data = response.read(_MAX_BYTES + 1)
        if len(data) > _MAX_BYTES:
            return 0, ""
        return 200, json.loads(data.decode("utf-8"))
    finally:
        connection.close()


def _reply(provider, response):
    if provider in {"groq", "cloudflare"}:
        choices = response["choices"]
        if not isinstance(choices, list) or len(choices) != 1 or choices[0]["finish_reason"] != "stop":
            return ""
        message = choices[0]["message"]
        if (message.get("role") != "assistant" or message.get("tool_calls") or message.get("function_call")
                or message.get("refusal") or response.get("executed_tools") or message.get("executed_tools")):
            return ""
        return message["content"]
    if response.get("promptFeedback", {}).get("blockReason"):
        return ""
    candidates = response["candidates"]
    if not isinstance(candidates, list) or len(candidates) != 1 or candidates[0]["finishReason"] != "STOP":
        return ""
    content = candidates[0]["content"]
    parts = content["parts"]
    if not isinstance(parts, list) or not 0 < len(parts) <= 32 or content.get("role", "model") != "model":
        return ""
    if any(not isinstance(p, dict) or not isinstance(p.get("text"), str)
           or set(p) - {"text", "thought", "thoughtSignature"} for p in parts):
        return ""
    return "".join(part["text"] for part in parts if not part.get("thought"))


def _request(provider, service, api_key, prompt):
    if provider in {"groq", "cloudflare"}:
        payload = {"model": service.model, "stream": False, "messages": [
            {"role": "system", "content": _SYSTEM}, {"role": "user", "content": prompt}]}
        if provider == "groq":
            payload.update(max_completion_tokens=768, reasoning_effort="low", include_reasoning=False)
        else:
            payload["max_tokens"] = 512
        return {"Authorization": "Bearer " + api_key}, payload
    return {"x-goog-api-key": api_key}, {
        "systemInstruction": {"parts": [{"text": _SYSTEM}]},
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {"candidateCount": 1, "maxOutputTokens": 768},
    }


def answer_gemini_question(question, history=(), *, api_key="", free_tier_confirmed=False, provider="gemini", account_id=""):
    """Answer a typed question or a sealed preview explicitly approved in the UI."""
    preview = _verified_preview(question, history, provider)
    result = {k: preview[k] for k in ("state", "engine", "answer", "question", "notice", "address_checks", "provider")}
    if result["state"] == "invalid":
        return result
    if free_tier_confirmed is not True:
        return {**result, "state": "unavailable", "notice": "결제가 연결되지 않은 무료 등급 프로젝트인지 확인해 주세요."}
    service = _PROVIDERS[provider]
    if not isinstance(api_key, str) or not re.fullmatch(service.key_pattern, api_key):
        return {**result, "state": "unavailable", "notice": f"이 세션에서 사용할 {service.label} API 키를 확인해 주세요."}
    if provider == "cloudflare" and (not isinstance(account_id, str) or not re.fullmatch("[A-Fa-f0-9]{32}", account_id)):
        return {**result, "state": "unavailable", "notice": "Cloudflare 계정 ID 32자리를 확인해 주세요."}
    path = service.path.format(account_id=account_id) if provider == "cloudflare" else service.path
    facts = {k: preview[k] for k in ("question", "address_checks", "history")}
    prompt = json.dumps(facts, ensure_ascii=False, separators=(",", ":"))
    if api_key in prompt or provider == "cloudflare" and account_id.lower() in prompt.lower():
        return {**result, "question": "[가림]", "state": "unavailable",
                "notice": "질문이나 이전 대화에 인증정보가 포함되어 있습니다. 대화를 지우고 인증정보를 제외해 주세요."}
    headers, payload = _request(provider, service, api_key, prompt)
    try:
        status, response = _post(service, path, headers, payload)
        if status == 200:
            answer = _reply(provider, response)
            if isinstance(answer, str) and len(answer) <= report_assistant.MAX_ANSWER_CHARS and api_key not in answer:
                safe_answer = web_advisor.clean_web_answer(_hide_keys(answer))
                return {**result, "engine": provider, "state": "ready", "answer": safe_answer}
    except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        status = 0
    if status == 429:
        notice = f"{service.label}의 요청 한도에 도달했습니다. 기본 보안 안내를 표시합니다."
    elif status in {401, 403}:
        notice = f"{service.label} 인증 또는 프로젝트 접근 권한을 확인해 주세요. 기본 보안 안내를 표시합니다."
    else:
        notice = f"{service.label} 응답을 확인하지 못해 기본 보안 안내를 표시합니다."
    return {**result, "state": "unavailable", "notice": notice}
