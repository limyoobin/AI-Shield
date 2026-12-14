import copy
import json

import httpx
import pytest

from ai_shield.chat import local_ai
from ai_shield.watch.download_advisor import advise_download, asks_file_opening, file_opening_guidance

MODEL = "fixture-local:3b"
SECRET = "private-fixture@example.invalid"


@pytest.fixture
def row():
    return {
        "verdict": "REVIEW", "filename": SECRET, "reason": SECRET, "ai_note": SECRET,
        "evidence": [{"kind": "credentials", "quote": SECRET, "label": SECRET}],
        "summary": {"verdict": SECRET, "categories": {SECRET: 1}},
        "rule_ids": [SECRET], "visual": {"complete": True, "lines": 2, "qr": 0, "ocr": SECRET},
        "ai_context": {"state": "skipped"},
    }


@pytest.fixture
def ollama(monkeypatch):
    def install(answer=None, *, remote=False, unavailable=False):
        calls = []
        def reply(request):
            calls.append(request)
            assert request.url.host == "127.0.0.1" and request.url.port == 11434
            if unavailable:
                raise httpx.ConnectError("offline")
            if request.url.path == "/api/tags":
                return httpx.Response(200, json={"models": [{"name": MODEL, "size": 2_000_000,
                    "digest": "4" * 64, "details": {"format": "gguf"}}]})
            if request.url.path == "/api/show":
                return httpx.Response(200, json={"details": {"format": "gguf"}, "model_info": {
                    "general.architecture": "demo", "demo.context_length": 32768},
                    "remote_model": "remote" if remote else ""})
            assert request.url.path == "/api/generate"
            payload = {"answer": answer or "평소 쓰던 공식 앱에서 계정 상태를 확인하세요.", "citations": ["E01"]}
            return httpx.Response(200, json={"done": True, "response": json.dumps(payload)})
        monkeypatch.setattr(local_ai, "_client", lambda: httpx.AsyncClient(
            transport=httpx.MockTransport(reply), follow_redirects=False, trust_env=False))
        return calls
    return install


@pytest.mark.parametrize("intent", ["why", "next", "coverage"])
def test_local_advice_only_sends_reconstructed_metadata(row, ollama, intent):
    calls = ollama()
    original = copy.deepcopy(row)
    result = advise_download(row, intent, MODEL, enabled=True)
    assert result == {"state": "ready", "engine": "local-llm", "message": "평소 쓰던 공식 앱에서 계정 상태를 확인하세요.", "notice": ""}
    assert row == original
    assert [r.url.path for r in calls] == ["/api/tags", "/api/show", "/api/generate"]
    assert all(SECRET.encode() not in request.content for request in calls)
    prompt = json.loads(json.loads(calls[-1].content)["prompt"])
    assert prompt["previous_turns"] == [] and prompt["evidence"][1]["label"] == "인증정보 제출 요구"
    assert all(key not in repr(prompt) for key in ("filename", "ai_note", "rule_ids"))


@pytest.mark.parametrize("intent,model,enabled,state", [
    ("next", MODEL, False, "offline"), ("next", None, True, "unavailable"),
    ("next", "qwen:cloud", True, "unavailable"), (SECRET, MODEL, True, "invalid")])
def test_opt_in_model_and_question_allowlist_precede_network(row, ollama, intent, model, enabled, state):
    calls = ollama()
    result = advise_download(row, intent, model, enabled=enabled)
    assert not calls and result["engine"] == "offline-rules" and result["state"] == state
    assert SECRET not in str(result)


@pytest.mark.parametrize("arguments", [{"unavailable": True}, {"remote": True}, {"answer": "<img>"}])
def test_missing_remote_or_unvalidated_response_falls_back_to_specific_guidance(row, ollama, arguments):
    calls = ollama(**arguments)
    result = advise_download(row, "next", MODEL, enabled=True)
    assert result["state"] == "unavailable" and result["engine"] == "offline-rules"
    assert "공식 앱" in result["message"] and result["notice"]
    if arguments.get("remote") or arguments.get("unavailable"):
        assert "/api/generate" not in [r.url.path for r in calls]


@pytest.mark.parametrize("values,intent,expected", [
    ({"inspection_scope": "header_only"}, "coverage", "4 KiB"),
    ({"visual": {"complete": True, "lines": 0, "qr": 0}}, "coverage", "인식한 글자와 QR이 없습니다"),
    ({"visual": {"complete": False}}, "coverage", "완료하지 못했습니다"),
    ({"signature_mismatch": True}, "why", "시그니처가 일치하지"),
    ({"rule_ids": ["FILE_RISK_ACTIVE_EXTENSION"]}, "next", "실행 요소"),
    ({"rule_ids": ["VISUAL_QR_DESTINATION"]}, "next", "QR"),
    ({"summary": {"categories": {"sensitive_data": 2, SECRET: 5}}}, "next", "마스킹"),
    ({"evidence": [{"kind": "topic_shift"}, {"kind": "exfiltration"}]}, "why", "주변 설명"),
    ({"evidence": [{"kind": "exfiltration"}]}, "next", "수신처"),
])
def test_offline_response_matches_actual_facts(values, intent, expected):
    result = advise_download({"verdict": "REVIEW", **values}, intent)
    assert result["state"] == "offline" and expected in result["message"] and SECRET not in repr(result)


@pytest.mark.parametrize("values", [None, {"verdict": "typo"}, {"verdict": [SECRET]}])
def test_invalid_verdict_never_invokes_model(ollama, values):
    calls = ollama()
    result = advise_download(values, "why", MODEL, enabled=True)
    assert result["state"] == "invalid" and not calls


@pytest.mark.parametrize("question", [
    "그럼 그냥 열어도 돼?", "받은 파일 실행해도 되나요?", "문서를 열어 봐도 괜찮나요?",
    "이 파일 열면 위험해?", "열어도 될지 알려줘.", "그럼 안전한가요?", "이 정제본은 진짜 안전한가요?",
    "압축 파일을 열 수 있나요?", "CAN I OPEN THIS FILE?", "Is it safe to run it?",
    "검사를 다시 실행해도 되나요? 그럼 파일을 열어도 되나요?",
])
def test_opening_permission_is_recognized(question):
    assert asks_file_opening(question)


@pytest.mark.parametrize("question", [
    "파일이 실행되는 원리가 궁금해", "실행한 적이 있는데 이제 무엇을 해야 하나요?",
    "어느 구절이 이상한가요?", "안전 교육에 대한 설명을 써 줘", "검사를 다시 실행해도 되나요?",
    "브라우저를 열어도 돼?", None, [],
])
def test_unrelated_and_after_opening_questions_keep_their_own_context(question):
    assert not asks_file_opening(question)


@pytest.mark.parametrize(("verdict", "phrase"), [
    ("ALLOW", "검사한 범위"), ("SANITIZE", "정제본"), ("REVIEW", "검토 보류"),
    ("BLOCK", "전달 차단"), ("ERROR", "완료하지 못해"),
])
def test_file_opening_guidance_is_specific_to_the_actual_verdict(verdict, phrase):
    text = file_opening_guidance(verdict)
    assert phrase in text and all(term not in text for term in ("열어도 됩니다", "실행하세요", "안전합니다"))
    assert not file_opening_guidance("UNKNOWN") and not file_opening_guidance({})
