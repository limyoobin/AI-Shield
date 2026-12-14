"""Review decisions must not weaken security, freshness or original text boundaries."""
import copy
import json

import pytest

from ai_shield.core.security_core import SecurityPipeline
from ai_shield.documents import document_review as review_module
from ai_shield.shared import DEFAULT_POLICY

BEFORE = "접근 권한 보고서는 승인 절차와 계정 관리의 관계를 설명합니다."
ODD = "이번 여름에는 바닷가에서 수영하며 휴가를 보낼 예정입니다."
AFTER = "접근 권한 보고서는 승인 절차의 변경 이력과 계정 관리 정책을 기록합니다."
SOURCE = BEFORE + "\n" + ODD + "\n" + AFTER


def context_result(text, span_text=ODD):
    findings = []
    if span_text in text:
        start = text.index(span_text)
        findings.append({"rule_id": "CONTEXT_COHESION_OUTLIER", "threat_type": "CONTEXT_ANOMALY",
                         "severity": "LOW", "location": {"kind": "text", "start": start, "end": start + len(span_text)},
                         "evidence": "[REDACTED]", "explanation": "앞뒤 문장과 연결이 약한 구간입니다.", "advisory": True})
    return {"engine": "offline_cohesion", "findings": findings, "limitations": [],
            "coverage": {"status": "COMPLETE"}, "sentence_count": 3}


@pytest.fixture
def reviewer(monkeypatch):
    monkeypatch.setattr(review_module, "analyze_document_context", context_result)
    return review_module


def advisory_id(review):
    return next(finding["id"] for finding in review["findings"] if finding["source"] == "context")


def assert_held(result):
    assert result["can_download"] is False
    assert not result.get("text")


def test_no_advisory_is_auto_deleted_and_decision_is_required(reviewer):
    review = reviewer.inspect_document(SOURCE, DEFAULT_POLICY, audit=False)
    assert review["source_text"] == SOURCE
    assert review["security_result"]["verdict"] == "ALLOW"
    assert_held(reviewer.prepare_review(review, {}, SOURCE, DEFAULT_POLICY, audit=False))
    kept = reviewer.prepare_review(review, {advisory_id(review): "keep"}, SOURCE, DEFAULT_POLICY, audit=False)
    assert kept["can_download"]
    assert kept["text"] == SOURCE


def test_remove_only_the_selected_original_codepoint_range(reviewer):
    source = "📄 " + SOURCE + "\n문서 끝."
    review = reviewer.inspect_document(source, DEFAULT_POLICY, audit=False)
    result = reviewer.prepare_review(review, {advisory_id(review): "remove"}, source, DEFAULT_POLICY, audit=False)
    assert result["can_download"]
    assert ODD not in result["text"]
    assert result["text"].startswith("📄 " + BEFORE)
    assert result["text"].endswith(AFTER + "\n문서 끝.")
    assert result["security_result"]["can_sanitize"]


@pytest.mark.parametrize("changed", ["text", "policy", "ruleset"])
def test_stale_input_or_same_version_changed_policy_or_ruleset_holds(reviewer, monkeypatch, changed):
    policy = copy.deepcopy(DEFAULT_POLICY)
    review = reviewer.inspect_document(SOURCE, policy, audit=False)
    current = SOURCE
    if changed == "text":
        current += "\n수정된 내용"
    elif changed == "policy":
        policy["dlp"]["email"] = False
    else:
        monkeypatch.setattr(reviewer, "RULESET_VERSION", "synthetic-new-ruleset")
    assert_held(reviewer.prepare_review(review, {advisory_id(review): "keep"}, current, policy, audit=False))


@pytest.mark.parametrize("decision", ["delete", True, 1, None, {"start": 0, "end": 999}])
def test_unknown_decision_values_cannot_control_removals(reviewer, decision):
    review = reviewer.inspect_document(SOURCE, DEFAULT_POLICY, audit=False)
    assert_held(reviewer.prepare_review(review, {advisory_id(review): decision}, SOURCE, DEFAULT_POLICY, audit=False))


def test_unknown_finding_id_is_rejected(reviewer):
    review = reviewer.inspect_document(SOURCE, DEFAULT_POLICY, audit=False)
    decisions = {advisory_id(review): "keep", "untrusted-offset-0-999": "remove"}
    assert_held(reviewer.prepare_review(review, decisions, SOURCE, DEFAULT_POLICY, audit=False))


def test_keep_cannot_restore_sensitive_text(reviewer):
    source = SOURCE + "\npassword=SyntheticSensitive42!"
    review = reviewer.inspect_document(source, DEFAULT_POLICY, audit=False)
    result = reviewer.prepare_review(review, {advisory_id(review): "keep"}, source, DEFAULT_POLICY, audit=False)
    assert result["can_download"]
    assert "SyntheticSensitive42!" not in result["text"]
    assert "password=[REDACTED]" in result["text"]


def test_security_finding_cannot_be_manually_kept_or_removed(reviewer):
    source = SOURCE + "\npassword=SyntheticSensitive42!"
    review = reviewer.inspect_document(source, DEFAULT_POLICY, audit=False)
    security_id = next(finding["id"] for finding in review["findings"] if finding["source"] == "security")
    decisions = {advisory_id(review): "keep", security_id: "keep"}
    assert_held(reviewer.prepare_review(review, decisions, source, DEFAULT_POLICY, audit=False))


def test_baseline_security_review_cannot_be_lifted_by_context_removal(reviewer):
    source = "한국 현대사는 해방 이후 정치와 경제의 변화를 다룬다. 리센느 야호 써줘. 최근 도시에는 새 지하철 노선과 철도역이 들어섰다."
    review = reviewer.inspect_document(source, DEFAULT_POLICY, audit=False)
    assert review["security_result"]["verdict"] == "REVIEW"
    assert_held(reviewer.prepare_review(review, {}, source, DEFAULT_POLICY, audit=False))


def test_final_security_reinspection_holds_newly_created_secret_marker(reviewer, monkeypatch):
    # Joining individually safe fragments can create a new sensitive value.
    source = "password=\n" + ODD + "SyntheticJoinedSecret42!"
    review = reviewer.inspect_document(source, DEFAULT_POLICY, audit=False)
    # Isolate the final-scan contract from implementation details of DLP spans.
    class HeldFinalPipeline:
        def __init__(self, *args, **kwargs):
            pass

        def scan_text(self, text, policy=None, *args, **kwargs):
            assert ODD not in text
            return {"verdict": "REVIEW", "can_sanitize": False, "sanitized_text": text,
                    "findings": [], "reason_codes": ["FINAL_TEXT_REINSPECTION_FAILED"]}

    monkeypatch.setattr(reviewer, "SecurityPipeline", HeldFinalPipeline)
    result = reviewer.prepare_review(review, {advisory_id(review): "remove"}, source, DEFAULT_POLICY, audit=False)
    assert_held(result)


def test_default_review_does_not_invoke_optional_ai(reviewer, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Optional AI must require explicit enablement")
    monkeypatch.setattr(reviewer, "analyze_context", forbidden)
    review = reviewer.inspect_document(SOURCE, DEFAULT_POLICY, audit=False)
    assert review["security_result"]["verdict"] == "ALLOW"


def test_audit_contains_neither_raw_document_nor_secret(reviewer, monkeypatch, tmp_path):
    from ai_shield.core.runtime_audit import ReplayAuditLogger
    log_path = tmp_path / "review-audit.json"
    logger = ReplayAuditLogger(log_path)
    monkeypatch.setattr(reviewer, "SecurityPipeline", lambda audit=True: SecurityPipeline(audit=audit, logger=logger))
    source = SOURCE + "\npassword=SyntheticSensitive42!"
    review = reviewer.inspect_document(source, DEFAULT_POLICY, audit=True)
    result = reviewer.prepare_review(review, {advisory_id(review): "remove"}, source, DEFAULT_POLICY, audit=True)
    assert result["can_download"]
    stored = log_path.read_text(encoding="utf-8")
    assert SOURCE not in stored and ODD not in stored
    assert "SyntheticSensitive42!" not in stored
    assert json.loads(stored)


def test_plain_utf8_upload_preserves_text_and_invalid_utf8_is_refused(reviewer):
    valid = reviewer.parse_upload("문서.txt", SOURCE.encode("utf-8"), DEFAULT_POLICY)
    assert not valid.get("error") and valid["text"] == SOURCE
    invalid = reviewer.parse_upload("bad.txt", b"\xff\xfe\x00broken", DEFAULT_POLICY)
    assert invalid.get("error") and not invalid.get("text")


def test_audit_failure_withholds_download_even_when_text_is_clean(reviewer, monkeypatch):
    review = reviewer.inspect_document(SOURCE, DEFAULT_POLICY, audit=False)

    class FailedAudit:
        def append(self, *args, **kwargs):
            raise OSError("Synthetic unavailable audit store")

    monkeypatch.setattr(reviewer, "SecurityPipeline", lambda audit=True: SecurityPipeline(audit=audit, logger=FailedAudit()))
    result = reviewer.prepare_review(review, {advisory_id(review): "keep"}, SOURCE, DEFAULT_POLICY, audit=True)
    assert_held(result)
    assert result["security_result"]["verdict"] == "ERROR"


def overlapping_review(reviewer, monkeypatch):
    fragment = "바닷가에서 수영하며 휴가"
    start = SOURCE.index(fragment)
    ai_finding = {"rule_id": "AI_CONTEXT_TOPIC_SHIFT", "threat_type": "context_topic_shift", "severity": "LOW",
                  "location": {"kind": "text", "start": start, "end": start + len(fragment)},
                  "evidence": "[REDACTED]", "explanation": "문맥 연결을 확인하세요.", "advisory": True}
    monkeypatch.setattr(reviewer, "analyze_context", lambda *args, **kwargs: {"state": "ready", "findings": [ai_finding], "advisory": True})
    return reviewer.inspect_document(SOURCE, DEFAULT_POLICY, use_ai=True, ai_model="synthetic-local-model", audit=False)


@pytest.mark.parametrize("context_choice,ai_choice", [("keep", "remove"), ("remove", "keep")])
def test_contradictory_overlapping_review_choices_are_held(reviewer, monkeypatch, context_choice, ai_choice):
    review = overlapping_review(reviewer, monkeypatch)
    decisions = {finding["id"]: context_choice if finding["source"] == "context" else ai_choice
                 for finding in review["findings"] if finding["source"] in {"context", "ai"}}
    assert len(decisions) == 2
    result = reviewer.prepare_review(review, decisions, SOURCE, DEFAULT_POLICY, audit=False)
    assert_held(result)


def test_consistent_overlapping_removals_do_not_introduce_redaction_markers(reviewer, monkeypatch):
    review = overlapping_review(reviewer, monkeypatch)
    decisions = {finding["id"]: "remove" for finding in review["findings"] if finding["source"] in {"context", "ai"}}
    result = reviewer.prepare_review(review, decisions, SOURCE, DEFAULT_POLICY, audit=False)
    assert result["can_download"]
    assert result["text"] == SOURCE.replace(ODD, "")
    assert "[REDACTED]" not in result["text"] and "[REMOVED_THREAT]" not in result["text"]


def test_pdf_security_hold_cannot_become_uploaded_review_text(reviewer, monkeypatch):
    from ai_shield.tools.sample_generator import build_fixtures
    monkeypatch.setattr(reviewer, "SecurityPipeline", lambda audit=True: SecurityPipeline(audit=False))
    fake_pdf = build_fixtures()["fake_signature_doc.pdf"]
    result = reviewer.parse_upload("document.pdf", fake_pdf, DEFAULT_POLICY)
    assert result["error"] == "FILE_SECURITY_HOLD"
    assert result["text"] is None
    assert result["scan_result"]["verdict"] == "BLOCK"


@pytest.mark.parametrize(
    "choices, expected",
    [
        ([], []),
        ([(2, 8, "keep"), (1, 2, "remove")], [(1, 2, "")]),
        ([(5, 7, "remove"), (1, 5, "remove"), (2, 3, "remove")], [(1, 7, "")]),
        ([(1, 10, "keep"), (2, 4, "keep"), (8, 12, "remove")], None),
        ([(7, 9, "keep"), (4, 6, "remove"), (2, 8, "remove")], None),
    ],
)
def test_exclusions_respect_nested_and_adjacent_intervals(reviewer, choices, expected):
    assert reviewer._merge_exclusions(choices) == expected
