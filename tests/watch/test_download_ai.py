import json

import httpx
import pytest

from ai_shield.chat import local_ai
from ai_shield.watch import download_ai

MODEL = "mock-local:3b"


@pytest.fixture
def service(monkeypatch):
    def install(*, context=False, remote=False):
        calls = []
        def handle(request):
            assert str(request.url).startswith("http://127.0.0.1:11434/api/")
            calls.append(request)
            if request.url.path == "/api/tags":
                return httpx.Response(200, json={"models": [{
                    "name": MODEL, "size": 2_000_000, "digest": "b" * 64,
                    "details": {"format": "gguf"}}]})
            if request.url.path == "/api/show":
                return httpx.Response(200, json={
                    "details": {"format": "gguf"}, "model_info": {
                        "general.architecture": "demo", "demo.context_length": 32768},
                    "remote_model": "remote" if remote else ""})
            assert request.url.path == "/api/generate"
            answer = ({"main_topic": "문서 연락처", "S1": "topic_shift"} if context
                      else {"answer": "민감정보 탐지 항목을 확인하세요.", "citations": ["E00"]})
            return httpx.Response(200, json={"done": True, "response": json.dumps(answer)})
        monkeypatch.setattr(local_ai, "_client", lambda: httpx.AsyncClient(
            transport=httpx.MockTransport(handle), follow_redirects=False, trust_env=False))
        return calls
    return install


def test_background_summary_never_sends_untrusted_fields(service):
    calls = service()
    secret = "private-name@example.com"
    scan = {"verdict": "REVIEW", "findings": [{"rule_id": "DLP_EMAIL",
            "threat_type": "DLP", "evidence": secret, "location": {"path": secret}}],
            "filename": secret, "sanitized_text": secret, "reason_codes": [secret]}
    summary = download_ai.summarize_scan(scan)
    assert summary == {"verdict": "REVIEW", "categories": {"sensitive_data": 1}}
    result = download_ai.explain_scan({**summary, "path": secret}, MODEL, enabled=True)
    assert result["state"] == "ready" and secret not in str(result)
    assert [call.url.path for call in calls] == ["/api/tags", "/api/show", "/api/generate"]
    assert all(secret.encode() not in call.content for call in calls)
    prompt = json.loads(json.loads(calls[-1].content)["prompt"])
    assert prompt["evidence"] == [{"id": "E00", "verdict": "REVIEW", "counts": {"민감정보 형태": 1}}]


def test_disabled_invalid_or_unknown_summary_never_opens_network(service):
    calls = service()
    assert download_ai.review_download_text("예시", MODEL)["state"] == "disabled"
    assert download_ai.explain_scan({}, MODEL)["state"] == "disabled"
    for invalid in [{"verdict": "unknown", "categories": {}},
                    {"verdict": "REVIEW", "categories": {"private@example.com": 99}},
                    {"verdict": "ALLOW", "categories": {"format": False}}]:
        assert download_ai.explain_scan(invalid, MODEL, enabled=True)["state"] == "error"
    assert not calls


def test_opt_in_content_review_masks_before_send_and_keeps_only_counts(service):
    calls = service(context=True)
    result = download_ai.review_download_text("문서 연락처 demo@example.com 입니다.", MODEL, enabled=True)
    assert result == {"state": "ready", "message": "로컬 AI 문맥 검토 후보 · 주제 전환 1건",
                      "categories": {"topic_shift": 1}}
    prompt = json.loads(json.loads(calls[-1].content)["prompt"])
    assert prompt["ordered_document"]["S1"] == "문서 연락처 [REDACTED] 입니다."
    assert all(b"demo@example.com" not in call.content for call in calls)


def test_background_modes_reject_remote_alias_before_generation(service):
    calls = service(remote=True)
    summary = {"verdict": "ALLOW", "categories": {}}
    assert download_ai.explain_scan(summary, MODEL, enabled=True)["state"] == "error"
    assert download_ai.review_download_text("문장입니다.", MODEL, enabled=True)["state"] == "error"
    assert all(call.url.path != "/api/generate" for call in calls)


def test_context_evidence_is_sliced_from_the_masked_model_input(service):
    calls = service(context=True)
    result = download_ai.review_download_text("별자리 사진 담당자 demo@example.com", MODEL,
                                              enabled=True, include_evidence=True)
    assert result["state"] == "ready" and result["categories"] == {"topic_shift": 1}
    assert len(result["evidence"]) == 1
    assert "별자리" in result["evidence"][0]["quote"]
    assert "demo@example.com" not in repr(result)
    assert all(b"demo@example.com" not in call.content for call in calls)
