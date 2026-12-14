"""Cloud chat boundaries, using synthetic credentials and an in-memory TLS stub."""
import copy
import json
from unittest.mock import MagicMock

import pytest

from ai_shield.web import gemini_advisor as chat

ANSWER = "공식 앱을 직접 열어 계정 상태를 확인하세요."
QUESTION = "피싱 문자를 받았는데 어디서 확인하나요?"
KEYS = {"gemini": "AIza" + "a" * 35, "groq": "gsk_" + "x" * 52, "cloudflare": "cfut_" + "T" * 48}
PROVIDERS = tuple(KEYS)
ACCOUNT = "1a2b" * 8
ALT_KEY = "AQ." + "b" * 45


def sample(provider, answer=ANSWER):
    if provider in {"groq", "cloudflare"}:
        return {"choices": [{"finish_reason": "stop", "message": {
            "role": "assistant", "reasoning": "HIDDEN_REASONING", "content": answer}}]}
    return {"candidates": [{"finishReason": "STOP", "content": {"role": "model", "parts": [
        {"text": "HIDDEN_REASONING", "thought": True}, {"text": answer}]}}]}


@pytest.fixture(autouse=True)
def transport(monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(chat, "HTTPSConnection", client)
    response = client.return_value.getresponse.return_value
    response.status = 200
    response.getheader.return_value = "application/json; charset=utf-8"

    def no_local_llm(*args, **kwargs):
        pytest.fail("unexpected local model invocation")

    monkeypatch.setattr(chat.report_assistant, "_generate", no_local_llm)
    return client, response


def send(provider, question=QUESTION, **kwargs):
    return chat.answer_gemini_question(question, provider=provider, **{
        "api_key": KEYS[provider], "account_id": ACCOUNT if provider == "cloudflare" else "",
        "free_tier_confirmed": True, **kwargs})


def turn(provider, question=QUESTION):
    return {"question": question, "answer": ANSWER, "engine": provider, "state": "ready",
            "report": "PRIVATE_REPORT", "browser_history": "PRIVATE_HISTORY"}


@pytest.mark.parametrize("provider", PROVIDERS)
def test_only_exact_preview_is_sent(transport, provider):
    client, response = transport
    response.read.return_value = json.dumps(sample(provider)).encode()
    private = "naver-login.example.invalid/private?account=PERSONAL_TOKEN"
    history = [turn(provider, "앞 질문"), turn("local-llm", "LOCAL_ONLY"), turn(provider, f"내 키 {KEYS['groq']}")]
    preview = chat.prepare_gemini_question("이 주소 https://" + private + " 확인해줘", history, provider=provider)
    assert preview["address_checks"] and "네이버" in preview["address_checks"][0]
    assert preview["system_instruction"] and len(preview["history"]) == 1
    client.assert_not_called()
    result = send(provider, preview)
    client.assert_called_once()
    assert client.call_args.kwargs["timeout"] <= 30
    conn = client.return_value
    conn.request.assert_called_once()
    method, path = conn.request.call_args.args
    headers = conn.request.call_args.kwargs["headers"]
    wire = conn.request.call_args.kwargs["body"].decode()
    msg = json.loads(wire)
    if provider in {"groq", "cloudflare"}:
        if provider == "groq":
            assert client.call_args.args == ("api.groq.com",)
            assert path == "/openai/v1/chat/completions" and msg["model"] == "openai/gpt-oss-120b"
            assert msg["include_reasoning"] is False and msg["reasoning_effort"] == "low"
        else:
            assert client.call_args.args == ("api.cloudflare.com",)
            assert path == f"/client/v4/accounts/{ACCOUNT}/ai/v1/chat/completions"
            assert msg["model"] == "@cf/ibm-granite/granite-4.0-h-micro" and msg["max_tokens"] == 512
            assert ACCOUNT not in str(preview) and ACCOUNT not in str(result) and ACCOUNT not in wire
        assert headers["Authorization"] == "Bearer " + KEYS[provider] and "x-goog-api-key" not in headers
        assert msg["messages"][0]["content"] == preview["system_instruction"]
        assert "tools" not in msg
        facts = json.loads(msg["messages"][1]["content"])
    else:
        assert client.call_args.args == ("generativelanguage.googleapis.com",)
        assert path == "/v1beta/models/gemini-3.1-flash-lite:generateContent"
        assert headers["x-goog-api-key"] == KEYS[provider] and "Authorization" not in headers
        assert msg["systemInstruction"]["parts"][0]["text"] == preview["system_instruction"]
        assert "tools" not in msg
        facts = json.loads(msg["contents"][0]["parts"][0]["text"])
    assert method == "POST" and preview["endpoint"].format(account_id=ACCOUNT) == "https://" + client.call_args.args[0] + path
    assert facts == {k: preview[k] for k in ("question", "address_checks", "history")}
    for secret in ("PRIVATE_REPORT", "PRIVATE_HISTORY", "LOCAL_ONLY", "앞 질문", "example.invalid",
                   "PERSONAL_TOKEN", "_seal", KEYS["gemini"], KEYS["groq"]):
        assert secret not in wire
    response.read.assert_called_once_with(chat._MAX_BYTES + 1)
    conn.close.assert_called_once()
    assert result["answer"] == ANSWER and result["state"] == "ready" and result["engine"] == provider


@pytest.mark.parametrize("secret", [*KEYS.values(), ACCOUNT, "cfk_" + "T" * 48, "LegacyKeyZ" * 4, ALT_KEY, "synthetic@example.invalid",
                                   "010-1111-2222", "900101-1234567", "154879", "https%3A%2F%2Fprivate.invalid%2Freport",
                                   r"C:\demo\private.hwp", "ＡＩｚａ" + "T" * 32])
def test_scrubs_current_and_prior_sensitive_values(secret):
    row = turn("groq", "이 내용 " + secret)
    row["answer"] = "이전 답변 " + secret
    preview = chat.prepare_gemini_question("이 내용 " + secret, [row], provider="groq")
    cleaned = json.dumps([preview["question"], preview["history"]], ensure_ascii=False)
    assert secret not in cleaned and "private.invalid" not in cleaned and "T" * 32 not in cleaned


@pytest.mark.parametrize("provider", PROVIDERS)
def test_history_scope_and_size(provider):
    other = "gemini" if provider == "groq" else "groq"
    rows = [turn(other), turn(provider, "첫째"), turn(provider, "둘째"), turn(provider, "셋째"), turn(provider, "넷째")]
    preview = chat.prepare_gemini_question(QUESTION, rows, provider=provider)
    assert [r["question"] for r in preview["history"]] == ["둘째", "셋째", "넷째"]
    for last in [turn(other), turn("local-llm"), {"engine": provider, "state": "unavailable"}, "invalid"]:
        assert not chat.prepare_gemini_question(QUESTION, rows + [last], provider=provider)["history"]


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("patch", [{"free_tier_confirmed": False}, {"free_tier_confirmed": 1}, {"api_key": ""},
                                   {"api_key": "notvalid"}, {"api_key": "gsk_fake\r\nInvalid-Header"},
                                   {"api_key": None}])
def test_requires_explicit_confirmation_and_valid_key(transport, provider, patch):
    result = send(provider, **patch)
    assert result["state"] == "unavailable" and result["engine"] == "offline-rules"
    transport[0].assert_not_called()


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("bad", ["", "\u200b", None, ["document"], "가" * 1501])
def test_invalid_input_never_sends(transport, provider, bad):
    assert send(provider, bad)["state"] == "invalid"
    transport[0].assert_not_called()


@pytest.mark.parametrize("provider", PROVIDERS)
def test_must_match_reviewed_provider_and_keys(transport, provider):
    other = "groq" if provider == "gemini" else "gemini"
    preview = chat.prepare_gemini_question(QUESTION, provider=other)
    assert send(provider, preview)["engine"] == "offline-rules"
    assert send(provider, api_key=KEYS[other])["engine"] == "offline-rules"
    for field in ["endpoint", "model", "provider", "question", "history", "system_instruction", "address_checks"]:
        changed = copy.deepcopy(preview)
        changed[field] = "replacement"
        assert send(other, changed)["state"] == "invalid"
    assert chat.answer_gemini_question(QUESTION, provider="https://evil.invalid",
                                       api_key=KEYS[provider], free_tier_confirmed=True)["state"] == "invalid"
    transport[0].assert_not_called()


@pytest.mark.parametrize("status,notice", [(302, "확인하지 못해"), (401, "인증"), (403, "인증"), (429, "한도"), (503, "확인하지 못해")])
@pytest.mark.parametrize("provider", PROVIDERS)
def test_failure_never_redirects_retries_or_forwards_provider_error(transport, provider, status, notice):
    client, response = transport
    response.status = status
    response.read.return_value = b"PRIVATE_ERROR_URL"
    result = send(provider)
    assert result["state"] == "unavailable" and result["engine"] == "offline-rules" and notice in result["notice"]
    assert "PRIVATE_ERROR" not in str(result)
    client.assert_called_once()
    client.return_value.request.assert_called_once()
    response.read.assert_not_called()
    client.return_value.close.assert_called_once()


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("bad_output", ["https://link.invalid", "<b>텍스트</b>", "이 사이트는 안전합니다.",
                                        "가" * 1501, "", " ".join(KEYS.values())])
def test_only_safe_final_text_is_returned(transport, provider, bad_output):
    transport[1].read.return_value = json.dumps(sample(provider, bad_output)).encode()
    result = send(provider)
    assert (result["engine"], result["state"]) == ("offline-rules", "unavailable")


@pytest.mark.parametrize("provider,payload", [
    ("gemini", {"candidates": [], "promptFeedback": {"blockReason": "SAFETY"}}),
    ("gemini", {"candidates": [{"finishReason": "MAX_TOKENS"}]}),
    ("gemini", {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"functionCall": {"name": "f"}}]}}]}),
    ("groq", {"choices": [{"finish_reason": "tool_calls", "message": {"tool_calls": []}}]}),
    ("groq", {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": ANSWER,
                                                                "tool_calls": [{"function": {}}]}}]}),
    ("groq", {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": ["PRIVATE"]}}]}),
    ("gemini", []), ("groq", None),
])
def test_unsupported_response_uses_rules_only(transport, provider, payload):
    transport[1].read.return_value = json.dumps(payload).encode()
    assert send(provider)["state"] == "unavailable"


@pytest.mark.parametrize("case", ["timeout", "parse", "oversize", "mime"])
def test_bounded_transport_failures_are_private(transport, case):
    client, response = transport
    if case == "timeout":
        client.return_value.getresponse.side_effect = TimeoutError("PRIVATE ERROR")
    elif case == "parse":
        response.read.return_value = b"[invalid PRIVATE ERROR"
    elif case == "oversize":
        response.read.return_value = b"x" * (chat._MAX_BYTES + 1)
    elif case == "mime":
        response.getheader.return_value = "text/html; charset=utf-8"
    result = send("groq")
    assert result["state"] == "unavailable" and "PRIVATE" not in str(result)
    client.return_value.close.assert_called_once()


@pytest.mark.parametrize("account", [None, "", "a" * 31, "g" * 32, "a" * 31 + "/", ACCOUNT + "?other=1", ACCOUNT + "\n"])
def test_cloudflare_account_id_stays_in_fixed_path_only(transport, account):
    assert send("cloudflare", account_id=account)["state"] == "unavailable"
    transport[0].assert_not_called()


@pytest.mark.parametrize("token", [KEYS["groq"], KEYS["gemini"], ALT_KEY, "cfk_" + "Z" * 48, "cfoat_" + "Z" * 48,
                                  "0123" * 10, "gsk_" + "X" * 36, "cfk_" + "X" * 36, "any\nauth"])
def test_cloudflare_rejects_other_provider_or_global_keys(transport, token):
    assert send("cloudflare", api_key=token)["state"] == "unavailable"
    transport[0].assert_not_called()


@pytest.mark.parametrize("token", [KEYS["cloudflare"], "cfat_" + "Z" * 48, "LegacyKeyZ" * 4])
def test_cloudflare_token_only_in_authorization_header(transport, token):
    client, response = transport
    response.read.return_value = json.dumps(sample("cloudflare")).encode()
    result = send("cloudflare", "새 질문 " + token + " " + ACCOUNT, api_key=token)
    assert result["state"] == "ready" and token not in str(result) and ACCOUNT not in str(result)
    call = client.return_value.request.call_args
    assert call.kwargs["headers"]["Authorization"] == "Bearer " + token and token.encode() not in call.kwargs["body"]


@pytest.mark.parametrize("provider", PROVIDERS)
def test_all_other_provider_previews_rejected(transport, provider):
    for other in set(PROVIDERS) - {provider}:
        assert send(provider, chat.prepare_gemini_question(QUESTION, provider=other))["state"] == "invalid"
    transport[0].assert_not_called()
