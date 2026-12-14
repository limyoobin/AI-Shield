import json
from unittest.mock import AsyncMock

import httpx
import pytest

from ai_shield.chat import local_ai, report_assistant
from ai_shield.web.web_advisor import answer_web_question, clean_web_answer, prepare_web_chat

MODEL = "synthetic:local-test"


def test_two_freely_typed_questions_reach_only_loopback_with_scrubbed_dialogue(monkeypatch):
    posts = []
    def reply(req):
        assert req.url.host == "127.0.0.1" and req.url.port == 11434
        if req.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": MODEL, "size": 2_000_000,
                "digest": "1" * 64, "details": {"format": "gguf"}}]})
        if req.url.path == "/api/show":
            return httpx.Response(200, json={"details": {"format": "gguf"}, "model_info": {
                "general.architecture": "qa", "qa.context_length": 32768}})
        assert req.url.path == "/api/generate"
        wire = json.loads(req.content)
        assert wire["model"] == MODEL + ":local" and "tools" not in wire
        posts.append(json.loads(wire["prompt"]))
        return httpx.Response(200, json={"done": True, "response": json.dumps({
            "answer": "평소 쓰던 공식 앱에서 비밀번호를 변경하고 최근 로그인을 확인하세요.", "citations": ["E01"]})})
    monkeypatch.setattr(local_ai, "_client", lambda: httpx.AsyncClient(
        transport=httpx.MockTransport(reply), follow_redirects=False, trust_env=False))
    first = answer_web_question("https://naver-login.example.invalid/private-ledger?account=november-fixture "
                                "이 문자 링크에 비밀번호를 입력했는데 어떻게 대처해야 할까요?",
                                model=MODEL, enabled=True)
    assert first["state"] == "ready" and first["engine"] == "local-llm"
    assert "네이버" in first["address_checks"][0] and "사칭" in first["address_checks"][0]
    follow_up = "그럼 다른 계정에도 같은 비밀번호를 썼다면 뭘 먼저 하죠?"
    second = answer_web_question(follow_up, [first], model=MODEL, enabled=True)
    assert second["state"] == "ready" and posts[-1]["question"] == follow_up
    assert posts[-1]["previous_turns"] == [{"question": first["question"], "answer": first["answer"]}]
    for secret in ("example.invalid", "naver-login", "private-ledger", "november-fixture"):
        assert secret not in repr([posts, first, second])


@pytest.mark.parametrize("raw,secret", [
    ("https://user:demopass@notes.example.invalid/abs?x=private", "demopass"),
    ("https%3A%2F%2Ffoo.example.invalid%2Fuser%3Fkey%3Dprivate_payload", "private_payload"),
    ("이메일 demo-person@example.invalid 로 왔어요", "demo-person"),
    ("아이디 qa-user-4090 라고 적혀요", "qa-user-4090"),
    ("password 'private dog phrase' 를 보냈어요", "private dog phrase"),
    ("my password is 'private long phrase' should I change it?", "private long phrase"),
    ("비번은 abcPrivate 라고 입력했어요", "abcPrivate"),
    ("키를 AIzaQaSyntheticAccessTokenExample 라고 입력했어요", "QaSyntheticAccessToken"),
    ("연락처 010-1234-6789 입니다.", "1234"),
    ("OTP는 465728 입니다", "465728"),
    ("메일 계정 https&#58;&#47;&#47;embedded.invalid/tracktoken", "tracktoken"),
    ("토큰 api_key=ABCD-synthetic-testing", "ABCD"),
    ("private-host.example.invalid/record?row=non-public", "non-public"),
    ("기관.테스트/거래/식별자 이것도 궁금해요.", "식별자"),
    ("경로 C:\\Users\\demo\\account_info.txt 뭐죠?", "account_info"),
    ("내부 [2001:db8::27]:8080/account/secret 보였어", "db8"),
    ("?account=private_identifier 라는 부분", "private_identifier"),
])
def test_common_private_material_absent_from_returned_turn_and_payload(monkeypatch, raw, secret):
    generated = AsyncMock(return_value=("공식 앱에서 최근 활동을 확인하세요.", ["E00"]))
    monkeypatch.setattr(report_assistant, "_generate", generated)
    response = answer_web_question(raw, [{"question": raw, "answer": raw, "extra": raw}], model=MODEL, enabled=True)
    assert response["state"] == "ready" and generated.await_count == 1
    assert secret not in repr(response) and secret not in repr(generated.await_args)


@pytest.mark.parametrize("question,expected", [
    ("http://sample.example.invalid/ 여기는?", "HTTP"),
    ("https://bank-verify-shinhan.example.invalid/ 확인", "신한은행"),
    ("https://someusername@sample.example.invalid/ 확인", "사용자정보"),
    ("https://example.invalid 확인", "운영자나 페이지 내용은 확인하지"),
    ("https://shop.naver.com 확인", "운영자나 페이지 내용은 확인하지"),
    ("https://[broken.invalid 확인", "해석하기"),
])
def test_pasted_urls_yield_local_grounded_facts_offline(question, expected):
    response = answer_web_question(question)
    assert response["state"] == "offline" and response["engine"] == "offline-rules"
    assert expected in response["address_checks"][0]
    assert ".invalid" not in repr(response) and ".com" not in repr(response)


@pytest.mark.parametrize("answer", ["안전한 사이트입니다.", "그 사이트는 피싱이 아닙니다.", "그 페이지를 직접 방문했습니다."])
def test_unverified_safety_or_browser_claims_fall_back(monkeypatch, answer):
    monkeypatch.setattr(report_assistant, "_generate", AsyncMock(return_value=(answer, ["E00"])))
    result = answer_web_question("https://example.invalid 괜찮아?", model=MODEL, enabled=True)
    assert result["state"] == "unavailable" and result["engine"] == "offline-rules"
    assert answer != result["answer"] and result["address_checks"]


def test_model_unavailable_after_password_was_entered_gives_recovery_guidance(monkeypatch):
    monkeypatch.setattr(report_assistant, "_generate", AsyncMock(side_effect=local_ai._LocalAIError("AI_TIMEOUT")))
    response = answer_web_question("은행 암호를 입력했어요. 어떻게 하죠?", model=MODEL, enabled=True)
    assert "비밀번호를 바꾸고" in response["answer"] and "고객센터" in response["answer"]
    assert response["notice"] and response["state"] == "unavailable"


@pytest.mark.parametrize("raw", ["", " ", None, ["not-text"], "x" * 1501])
def test_invalid_input_is_not_persisted_or_sent(monkeypatch, raw):
    generate = AsyncMock()
    monkeypatch.setattr(report_assistant, "_generate", generate)
    res = answer_web_question(raw, model=MODEL, enabled=True)
    assert res["question"] == "" and res["state"] == "invalid"
    generate.assert_not_awaited()


def test_preflight_for_other_explicitly_selected_providers_is_offline_and_private():
    private = "https://user:fixture-secret@news.example.invalid/demo?utm=owner"
    result, previous = prepare_web_chat("이 주소를 최근에 받았어요 " + private,
                                        [{"question": private, "answer": "앞서 확인했어요."}])
    assert result["state"] == "offline" and result["address_checks"]
    assert previous == [{"question": "[주소 가림]", "answer": "앞서 확인했어요."}]
    assert not any(s in str((result, previous)) for s in ("fixture-secret", "news.example", "utm"))


@pytest.mark.parametrize("draft", ["온라인 확인: https://example.invalid", "<a>닫기</a>",
                                   "공식 사이트입니다.", "", None, "a" * 1501])
def test_common_output_filter_guards_other_provider_answers(draft):
    with pytest.raises(ValueError):
        clean_web_answer(draft)
