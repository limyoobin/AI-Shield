"""Pure state helpers: reruns and Replay do not create additional scan counts."""
from __future__ import annotations


EXPERT_INPUT_KEYS = (
    "context_document", "context_ai_enabled", "context_ai_model", "paste_input", "expert_file_sample",
    "rag_document_text", "url_inspection_value", "expert_audit_verdict", "expert_audit_kind",
    "expert_audit_since", "expert_audit_selected", "expert_report_selection",
)


def retain_expert_inputs(session):
    """Retain intentional inputs even when the document surface renders instead."""
    for key in EXPERT_INPUT_KEYS:
        if key in session:
            session[key] = session[key]


def remember_scan(registry: dict, result: dict) -> None:
    if result.get("scan_id"):
        registry.setdefault(result["scan_id"], result)


def metric_counts(registry: dict, traces: dict | None = None) -> dict:
    scans = list(registry.values())
    return {
        "scans": len(scans),
        "structure": sum(any(f.get("threat_type") in {"file_structure","trailing_data","signature_mismatch"} or
            f.get("rule_id", "").startswith(("PNG_", "PDF_", "JPEG_", "SIG_", "FILE_", "HEX_"))
            for f in result.get("findings", [])) for result in scans),
        "dlp": sum(sum(f.get("threat_type", "").upper() == "DLP" or f.get("rule_id", "").startswith("DLP_")
                       for f in result.get("findings", [])) for result in scans),
        "actions": sum(item.get("guard", {}).get("verdict") == "BLOCK"
                       for trace in (traces or {}).values() for item in trace.get("trace", [])),
    }


def capture_cards(session: dict) -> list[dict]:
    """Every card carries the same synthetic run ID, preventing stale-run mixing."""
    run_id = session["demo_session_id"]
    return [{"demo_session_id": run_id, "title": name, "result": session[key]}
            for name, key in [("클립보드 DLP", "paste"), ("HxD 파일 검사", "file"),
                              ("RAG·행동·피싱", "rag"), ("감사·Replay", "audit")]]
