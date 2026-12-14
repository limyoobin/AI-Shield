"""Trust-boundary tests for context review presentation and delivery."""
import copy

from ai_shield.documents.context_workbench import (
    evidence_ranges,
    highlighted_document,
    review_fingerprint,
)
from ai_shield.shared import DEFAULT_POLICY


def test_untrusted_evidence_is_escaped_and_invalid_offsets_are_ignored():
    text = '<img src="https://example.test/leak">내용'
    findings = [{"location": {"start": 0, "end": len(text)}},
                {"location": {"start": -1, "end": 2}},
                {"location": {"start": True, "end": 5}},
                {"location": {"start": 0, "end": 5000}},
                {"location": {"start": 0, "end": 2, "source_field": "html"}}]
    assert len(evidence_ranges(text, findings)) == 1
    rendered = highlighted_document(text, findings)
    assert "<img " not in rendered and "&lt;img" in rendered
    assert rendered.count("<mark ") == 1


def test_changed_text_or_same_version_changed_policy_invalidates_review():
    policy = copy.deepcopy(DEFAULT_POLICY)
    original = review_fingerprint("original", policy)
    assert original != review_fingerprint("edited", policy)
    policy["dlp"]["email"] = False
    assert original != review_fingerprint("original", policy)
