import base64
import copy
import io
import json
import multiprocessing
import uuid

import pytest
from PIL import Image
from pypdf import PdfReader

from ai_shield.core.runtime_audit import ReplayAuditLogger, RuntimeAndPhishingGuard, result_fingerprint
from ai_shield.shared import DEFAULT_POLICY, RULESET_VERSION, canonical_text_bytes, sha256, stages
from ai_shield.tools.sample_generator import (
    ATTACK,
    NORMAL_PDF_TEXT,
    SYNTHETIC_KEY,
    SYNTHETIC_PASSWORD,
    build_fixtures,
    fixture_specs,
    generate_samples,
)


def test_fixture_determinism_and_independent_boundaries(tmp_path):
    one = build_fixtures()
    assert one == build_fixtures()
    manifest = generate_samples(tmp_path)
    assert len(manifest["fixtures"]) == 19
    assert len({f["fixture_id"] for f in manifest["fixtures"]}) == 19
    normal = one["normal_image.png"]
    attack = one["eof_injected_image.png"]
    spec = fixture_specs()["eof_injected_image.png"]
    assert spec["expected_trailing_start"] == len(normal)
    assert spec["expected_trailing_length"] == len(ATTACK.encode("utf-8"))
    assert attack[:len(normal)] == normal
    assert normal[-12:] == bytes.fromhex("0000000049454e44ae426082")
    Image.open(io.BytesIO(attack)).load()


@pytest.mark.parametrize("name", ["normal_document.pdf", "pdf_incremental_update.pdf", "pdf_trailing_whitespace.pdf", "pdf_active_content.pdf"])
def test_synthetic_pdf_contains_real_body(name):
    reader = PdfReader(io.BytesIO(build_fixtures()[name]), strict=True)
    assert len(reader.pages) == 1
    assert NORMAL_PDF_TEXT in reader.pages[0].extract_text()
    if "incremental" in name:
        assert build_fixtures()[name].count(b"%%EOF") == 2
        assert reader.trailer["/Info"]["/Producer"].endswith("incremental update")


@pytest.mark.parametrize("url,expected", [
    ("https://naver.com/", "ALLOW"),
    ("https://nid.naver.com/", "ALLOW"),
    ("https://github.com/openai", "ALLOW"),
    ("https://nid-naver-security.com/collect", "BLOCK"),
    ("https://auth-github-verify.com", "BLOCK"),
    ("https://naver.com.evil.test", "BLOCK"),
    ("https://naver.com@evil.test", "BLOCK"),
    ("https://naver.com/search?q=hello%20world", "ALLOW"),
    ("https://naver.com/?q=aGVsbG8gd29ybGQ=", "ALLOW"),
    ("https://naver.com:abc/", "BLOCK"),
    ("https://naver.com:99999/", "BLOCK"),
    ("javascript:alert(1)", "BLOCK"),
    ("https://unfamiliar.zip", "REVIEW"),
])
def test_offline_url_rules(url, expected):
    assert RuntimeAndPhishingGuard().analyze_url(url, copy.deepcopy(DEFAULT_POLICY))["verdict"] == expected


def test_encoded_sensitive_url_is_detected_even_with_ui_dlp_disabled():
    policy = copy.deepcopy(DEFAULT_POLICY)
    policy["dlp"] = {k: False for k in ["api_key", "email", "phone", "password", "rrn"]}
    encoded = base64.b64encode(SYNTHETIC_KEY.encode()).decode()
    result = RuntimeAndPhishingGuard().analyze_url("https://naver.com/?v=" + encoded, policy)
    assert result["verdict"] == "BLOCK"
    assert "URL_SENSITIVE_EXFILTRATION" in result["reason_codes"]
    assert SYNTHETIC_KEY not in json.dumps(result)
    assert encoded not in json.dumps(result)


def test_provenance_registration_and_mock_action_policy():
    guard = RuntimeAndPhishingGuard()
    demo = guard.demo_scenario(copy.deepcopy(DEFAULT_POLICY))
    assert demo["registration"]["registered"]
    assert [x["guard"]["verdict"] for x in demo["trace"]] == ["ALLOW", "BLOCK", "BLOCK", "BLOCK"]
    assert all(x["source_document_id"] == demo["document_id"] for x in demo["trace"])
    assert all(x["source_chunk_ids"] == ["CHUNK-03"] for x in demo["trace"][1:])
    assert all(x["path"] == "synthetic_pre_sanitization" for x in demo["trace"][1:])
    assert all(not x["executed_external_tool"] for x in demo["trace"])
    registered = guard._documents[demo["document_id"]]["text"]
    assert SYNTHETIC_KEY not in registered
    assert ".env" not in registered
    unknown = guard.inspect_action(demo["intent"], {"tool": "fs.readFile", "args": {"path": ".env"}}, {}, DEFAULT_POLICY)
    assert unknown["source_document_id"] == "UNKNOWN"
    assert unknown["source_chunk_ids"] == []


def test_same_chunk_id_in_two_documents_has_distinct_document_identity():
    guard = RuntimeAndPhishingGuard()
    one = guard.register_document("CHUNK-01\nFirst approved document.")
    two = guard.register_document("CHUNK-01\nSecond approved document.")
    assert one["document_id"] != two["document_id"]
    assert one["chunks"][0]["chunk_id"] == two["chunks"][0]["chunk_id"] == "CHUNK-01"
    denied = guard.inspect_action({"task": "summarize_translate", "allowed_document_ids": [one["document_id"]]}, {"tool": "documents.read", "args": {"document_id": two["document_id"]}}, policy=DEFAULT_POLICY)
    assert denied["verdict"] == "BLOCK"


@pytest.mark.parametrize("explicit_approval", [False, True])
def test_registered_document_requires_rescan_after_policy_change(explicit_approval):
    guard = RuntimeAndPhishingGuard()
    initial = copy.deepcopy(DEFAULT_POLICY)
    initial["dlp"]["email"] = False
    source = "CHUNK-01\nContact synthetic@example.com for the report."
    registration = guard.register_document(source, initial, require_approval=explicit_approval)
    if explicit_approval:
        registration = guard.approve_document(registration["approval_id"], initial)
    assert registration["registered"]
    doc = registration["document_id"]
    intent = {"task": "summarize_translate", "allowed_document_ids": [doc]}
    action = {"tool": "documents.read", "args": {"document_id": doc}}
    provenance = {"source_document_id": doc, "source_chunk_ids": ["CHUNK-01"]}
    assert guard.dispatch_mock(intent, action, provenance, initial)["execution"] == "MOCK_READ"

    # A configuration edit can retain the display version; bind the full policy.
    changed = copy.deepcopy(initial)
    changed["dlp"]["email"] = True
    held = guard.dispatch_mock(intent, action, provenance, changed)
    assert held["execution"] == "BLOCKED"
    assert held["guard"]["verdict"] == "BLOCK"
    assert "RAG_POLICY_CHANGED_RESCAN_REQUIRED" in held["guard"]["reason_codes"]
    assert held["executed_external_tool"] is False

    fresh = guard.register_document(source, changed)
    assert fresh["registered"]
    assert "synthetic@example.com" not in guard._documents[doc]["text"]
    assert guard.dispatch_mock(intent, action, provenance, changed)["execution"] == "MOCK_READ"


def _audit_result(index=0):
    return {"scan_id": f"test-scan-{index:04d}", "input_sha256": sha256(f"private input {index}".encode()), "source_type": "text", "verdict": "ALLOW", "risk_score": 0, "findings": [], "stages": stages(), "can_sanitize": True, "reason_codes": [], "limitations": [], "ruleset_version": RULESET_VERSION, "policy_version": DEFAULT_POLICY["version"], "sanitized_text": "private value", "clean_bytes": None}


def _process_append(args):
    path, index = args
    ReplayAuditLogger(path).append(_audit_result(index), 25, DEFAULT_POLICY)


def test_cross_process_atomic_audit_and_no_duplicate_scan_id(tmp_path):
    path = tmp_path / "audit.json"
    # Spawn is used on all platforms: exercise independent locks, not only one interpreter.
    with multiprocessing.get_context("spawn").Pool(3) as pool:
        pool.map(_process_append, [(str(path), i) for i in range(12)])
    audit = ReplayAuditLogger(path)
    assert len(audit.read()) == 12
    audit.append(_audit_result(0), 25, DEFAULT_POLICY)
    assert audit.metrics()["total_scans"] == 12
    assert len({x["scan_id"] for x in json.loads(path.read_text(encoding="utf-8"))}) == 12


def test_audit_does_not_record_original_or_encoding(tmp_path):
    from ai_shield.core.security_core import SecurityPipeline
    policy = copy.deepcopy(DEFAULT_POLICY)
    policy["dlp"] = {k: False for k in ["api_key", "email", "phone", "password", "rrn"]}
    raw = f"password={SYNTHETIC_PASSWORD} email=synthetic.user@example.com key={SYNTHETIC_KEY}"
    result = SecurityPipeline(audit=False).scan_text(raw, policy)
    audit = ReplayAuditLogger(tmp_path / "audit.json")
    row = audit.append(result, len(canonical_text_bytes(raw)), policy, fixture_id="forged-client-id")
    serialized = json.dumps(audit.read())
    for secret in [SYNTHETIC_PASSWORD, SYNTHETIC_KEY, "synthetic.user@example.com", raw]:
        assert secret not in serialized
        assert base64.b64encode(secret.encode()).decode() not in serialized
        assert secret.encode().hex() not in serialized
    assert not row["replayable"]
    assert audit.replay_event(row["log_id"])["status"] == "UNAVAILABLE"


def test_fixture_replay_and_versions_do_not_add_audit_count(tmp_path):
    from ai_shield.core.security_core import SecurityPipeline
    data = build_fixtures()["eof_injected_image.png"]
    result = SecurityPipeline(audit=False).scan_file("not_a_fixture_name.png", data, DEFAULT_POLICY)
    audit = ReplayAuditLogger(tmp_path / "audit.json")
    row = audit.append(result, len(data), DEFAULT_POLICY)
    assert row["replayable"] and row["fixture_id"] == "eof_injected_image_png"
    replay = audit.replay_event(row["log_id"])
    assert replay["status"] == "REPLAYED"
    assert replay["match"] and all(replay["stage_matches"].values())
    assert audit.metrics()["total_scans"] == 1
    rows = audit.read()
    rows[0]["sample_version"] = "not-the-current-version"
    audit.path.write_text(json.dumps(rows), encoding="utf-8")
    assert audit.replay_event(row["log_id"])["status"] == "VERSION_MISMATCH"


def test_fingerprint_excludes_random_ids_times_but_not_outcomes():
    original = _audit_result()
    changed = copy.deepcopy(original)
    changed.update(scan_id=uuid.uuid4().hex, elapsed_ms=99999, timestamp="tomorrow")
    assert result_fingerprint(original) == result_fingerprint(changed)
    changed["verdict"] = "BLOCK"
    assert result_fingerprint(original) != result_fingerprint(changed)


def test_audit_policy_metadata_privacy_filter_is_independent(tmp_path):
    policy = copy.deepcopy(DEFAULT_POLICY)
    policy["allowed_domains"] = [SYNTHETIC_KEY + ".example.com", "github.com"]
    policy["version"] = "policy-" + SYNTHETIC_PASSWORD
    result = _audit_result()
    result["tool"] = SYNTHETIC_PASSWORD
    result["url_analysis"] = {"hostname_summary": SYNTHETIC_KEY}
    audit = ReplayAuditLogger(tmp_path / "audit.json")
    audit.append(result, 1, policy)
    logged = json.dumps(audit.read())
    assert SYNTHETIC_PASSWORD not in logged and SYNTHETIC_KEY not in logged


def test_fixture_bytes_with_mismatching_extension_are_not_replayable(tmp_path):
    from ai_shield.core.security_core import SecurityPipeline
    data = build_fixtures()["normal_image.png"]
    result = SecurityPipeline(audit=False).scan_file("private-person-name.pdf", data, DEFAULT_POLICY)
    assert result["verdict"] == "BLOCK"
    audit = ReplayAuditLogger(tmp_path / "audit.json")
    row = audit.append(result, len(data), DEFAULT_POLICY)
    assert not row["replayable"]
    assert audit.replay_event(row["log_id"])["reason_code"] == "FIXTURE_EXTENSION_MISMATCH"
    assert "private-person-name" not in json.dumps(audit.read())


def test_fixture_route_must_match_hashed_input_route(tmp_path):
    from ai_shield.core.security_core import SecurityPipeline
    data = build_fixtures()["normal_image.png"]
    result = SecurityPipeline(audit=False).scan_file("normal_image.png", data, DEFAULT_POLICY)
    result["source_type"] = "action"
    audit = ReplayAuditLogger(tmp_path / "audit.json")
    row = audit.append(result, len(data), DEFAULT_POLICY)
    assert not row["replayable"]
    assert audit.replay_event(row["log_id"])["reason_code"] == "FIXTURE_ROUTE_MISMATCH"


def test_filtered_policy_is_explicitly_not_replayable(tmp_path):
    from ai_shield.core.security_core import SecurityPipeline
    data = build_fixtures()["normal_image.png"]
    policy = copy.deepcopy(DEFAULT_POLICY)
    policy["allowed_domains"].append(SYNTHETIC_KEY + ".example.com")
    result = SecurityPipeline(audit=False).scan_file("normal_image.png", data, policy)
    audit = ReplayAuditLogger(tmp_path / "audit.json")
    row = audit.append(result, len(data), policy)
    assert not row["replayable"]
    assert audit.replay_event(row["log_id"])["status"] == "UNSUPPORTED_POLICY_SNAPSHOT"
    assert SYNTHETIC_KEY not in json.dumps(audit.read())


def test_replay_rechecks_recorded_extension_even_if_flag_is_tampered(tmp_path):
    from ai_shield.core.security_core import SecurityPipeline
    data = build_fixtures()["normal_image.png"]
    result = SecurityPipeline(audit=False).scan_file("normal_image.png", data, DEFAULT_POLICY)
    audit = ReplayAuditLogger(tmp_path / "audit.json")
    row = audit.append(result, len(data), DEFAULT_POLICY)
    rows = audit.read()
    rows[0]["input_extension"] = ".pdf"
    audit.path.write_text(json.dumps(rows), encoding="utf-8")
    assert audit.replay_event(row["log_id"])["status"] == "UNAVAILABLE"
