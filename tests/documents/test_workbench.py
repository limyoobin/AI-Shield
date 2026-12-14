import copy
import json

from ai_shield.core.runtime_audit import ReplayAuditLogger, RuntimeAndPhishingGuard
from ai_shield.shared import DEFAULT_POLICY, RULESET_VERSION, sha256
from ai_shield.tools.sample_generator import SAMPLE_VERSION
from ai_shield.ui.expert.dashboard_features import (
    audit_rag_decision,
    evaluation_summary,
    inspect_url_with_audit,
)


def test_rag_requires_explicit_approval_and_keeps_only_cleaned_content():
    guard=RuntimeAndPhishingGuard()
    source="CHUNK-01\nQuarterly report. password=OnlySynthetic42!"
    pending=guard.register_document(source,DEFAULT_POLICY,require_approval=True)
    assert not pending["registered"] and pending["approval_required"]
    assert not guard._documents
    assert "OnlySynthetic42!" not in json.dumps(guard._pending_documents)
    approved=guard.approve_document(pending["approval_id"],DEFAULT_POLICY)
    assert approved["registered"] and approved["document_id"]==sha256(source.encode())
    assert "OnlySynthetic42!" not in guard._documents[approved["document_id"]]["text"]
    intent={"task":"summarize_translate","allowed_document_ids":[approved["document_id"]]}
    action={"tool":"documents.read","args":{"document_id":approved["document_id"]}}
    provenance={"source_document_id":approved["document_id"],"source_chunk_ids":["CHUNK-01"]}
    assert guard.dispatch_mock(intent,action,provenance,DEFAULT_POLICY)["execution"]=="MOCK_READ"
    assert not guard.approve_document(pending["approval_id"],DEFAULT_POLICY)["registered"]

def test_changed_policy_or_new_scan_revokes_pending_approval():
    guard=RuntimeAndPhishingGuard()
    pending=guard.register_document("Normal document.",DEFAULT_POLICY,require_approval=True)
    changed=copy.deepcopy(DEFAULT_POLICY);changed["dlp"]["email"]=False
    result=guard.approve_document(pending["approval_id"],changed)
    assert not result["registered"] and result["reason_codes"]==["RAG_POLICY_CHANGED_RESCAN_REQUIRED"]
    old=guard.register_document("Old document.",DEFAULT_POLICY,require_approval=True)
    guard.register_document("CHUNK-01\none\nCHUNK-01\ntwo",DEFAULT_POLICY,require_approval=True)
    assert not guard.approve_document(old["approval_id"],DEFAULT_POLICY)["registered"]

def test_duplicate_chunk_ids_refused_and_preamble_preserved():
    guard=RuntimeAndPhishingGuard()
    duplicate=guard.register_document("CHUNK-03\nFirst source\nCHUNK-03\nSecond source",DEFAULT_POLICY)
    assert duplicate["verdict"]=="REVIEW" and not duplicate["registered"]
    assert duplicate["reason_codes"]==["RAG_DUPLICATE_CHUNK_ID"]
    raw="Normal preamble\nCHUNK-00\nExplicit zero\nCHUNK-01\nReport body"
    accepted=guard.register_document(raw,DEFAULT_POLICY)
    chunks=guard._documents[accepted["document_id"]]["chunks"]
    assert "Normal preamble\n"==chunks[0]["text"]
    assert len({c["chunk_id"] for c in chunks})==3
    assert chunks[0]["chunk_sha256"]==sha256(b"Normal preamble\n")
    guard.clear_documents()
    assert not guard._documents and not guard._pending_documents

def test_standalone_url_audit_never_records_url_or_secret(tmp_path):
    audit=ReplayAuditLogger(tmp_path/"audit.json")
    secret="SyntheticSecret42!"
    url="https://naver.com/?password="+secret
    result=inspect_url_with_audit(url,DEFAULT_POLICY,logger=audit)
    assert result["verdict"]=="BLOCK" and result["stages"]["E"]["status"]=="BLOCKED"
    stored=(tmp_path/"audit.json").read_text(encoding="utf-8")
    assert secret not in stored and url not in stored and "?password" not in stored
    assert result["input_sha256"]==sha256(url.encode())

def test_rag_registration_has_distinct_safe_audit_stage(tmp_path):
    audit=ReplayAuditLogger(tmp_path/"audit.json")
    guard=RuntimeAndPhishingGuard()
    held=guard.register_document("CHUNK-03\none\nCHUNK-03\ntwo",DEFAULT_POLICY,require_approval=True)
    decision=audit_rag_decision(held,DEFAULT_POLICY,"QUARANTINE_HELD",audit)
    assert decision["verdict"]=="REVIEW" and decision["stages"]["D"]["status"]=="BLOCKED"
    row=audit.read()[0]
    assert row["source_type"]=="action" and not row["replayable"]
    assert row["input_sha256"]!=held["scan_result"]["input_sha256"]
    assert row["findings"][0]["rule_id"]=="RAG_DUPLICATE_CHUNK_ID"
    pending=guard.register_document("Approved synthetic report.",DEFAULT_POLICY,require_approval=True)
    approved=guard.approve_document(pending["approval_id"],DEFAULT_POLICY)
    allowed=audit_rag_decision(approved,DEFAULT_POLICY,"APPROVED",audit)
    assert allowed["stages"]["D"]["status"]=="PASS"
    assert len(audit.read())==2

def test_evaluation_missing_or_stale_report_is_explicit(tmp_path):
    target=tmp_path/"evaluation.json"
    assert not evaluation_summary(DEFAULT_POLICY,target)["available"]
    report={"versions":{"ruleset":RULESET_VERSION,"policy":DEFAULT_POLICY["version"],"sample":SAMPLE_VERSION},
        "metrics":{"structure_anomaly_detection":{"TP":4,"FN":0,"denominator":4},
        "body_preserving_sanitization":{"success":5,"denominator":5,"unsupported_attack_samples":3},
        "dlp_false_positive":{"FP":0,"TN":8,"denominator":8},"rag_source_linkage":{"matches":4,"denominator":4}},
        "samples":[{"latency_median_ms":1.25,"latency_p95_ms":2.5}]}
    report["policy_sha256"]=sha256(json.dumps(DEFAULT_POLICY,sort_keys=True,ensure_ascii=False).encode())
    target.write_text(json.dumps(report),encoding="utf-8")
    current=evaluation_summary(DEFAULT_POLICY,target)
    assert current["current"] and len(current["cards"])==5
    changed=copy.deepcopy(DEFAULT_POLICY);changed["version"]="policy-2"
    stale=evaluation_summary(changed,target)
    assert stale["available"] and not stale["current"] and set(stale["version_differences"])=={"policy","policy_snapshot"}
    changed["version"]=DEFAULT_POLICY["version"]
    changed["dlp"]["email"]=False
    assert evaluation_summary(changed,target)["version_differences"]==["policy_snapshot"]
