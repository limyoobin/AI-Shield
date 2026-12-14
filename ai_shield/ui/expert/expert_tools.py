"""Focused expert workbenches; only the selected tool renders its input flow.

The outer workspace owns navigation and the result inspector. These functions
retain delivery/approval gates and return only a result matching the active input.
Uploads stay in session memory across tool switches; no input is written to disk.
"""
from __future__ import annotations

import copy
import json
import uuid

import streamlit as st

from ai_shield.core.content_security import DLPMasker
from ai_shield.core.runtime_audit import ReplayAuditLogger, RuntimeAndPhishingGuard
from ai_shield.core.security_core import SecurityPipeline
from ai_shield.documents.document_review import policy_fingerprint
from ai_shield.files.file_report import build_file_report, upload_fingerprint
from ai_shield.shared import (
    BASE_DIR,
    DEFAULT_POLICY,
    INSPECTED_EXTENSIONS,
    MAX_FILE_BYTES,
    RULESET_VERSION,
    canonical_text_bytes,
    sha256,
)
from ai_shield.ui.dashboard_ui import hex_html
from ai_shield.ui.expert.dashboard_features import (
    URL_REASONS,
    audit_rag_decision,
    evaluation_summary,
    inspect_url_with_audit,
)

PERSISTENT_INPUT_KEYS = (
    "paste_input", "expert_file_sample", "rag_document_text", "url_inspection_value",
    "expert_audit_verdict", "expert_audit_kind", "expert_audit_since", "expert_audit_selected",
)


def _collect(collect, result):
    if collect:
        value = collect(result)
        return value if isinstance(value, dict) else result
    return result


def _masked(value):
    if not isinstance(value, str) or not value: return "표시할 텍스트가 없습니다."
    policy = copy.deepcopy(DEFAULT_POLICY)
    policy["dlp"]["entropy_threshold"] = 0
    return DLPMasker().inspect(value, policy)["sanitized_text"]


def _eligible(result):
    return result.get("verdict") in {"ALLOW", "SANITIZE"} and result.get("can_sanitize") is True


def _policy_current(result, policy, snapshot):
    return snapshot == policy_fingerprint(policy) and result.get("ruleset_version") == RULESET_VERSION


def _upload_changed(prefix, widget_key, maximum):
    upload = st.session_state.get(widget_key)
    st.session_state.pop(prefix + "_upload_error", None)
    if upload is None:
        st.session_state.pop(prefix + "_upload_cache", None)
        return
    if upload.size > maximum:
        st.session_state.pop(prefix + "_upload_cache", None)
        st.session_state[prefix + "_upload_error"] = "파일 크기가 검사 한도를 넘었습니다. 더 작은 파일을 선택해 주세요."
        return
    data = upload.getvalue()
    if not data or len(data) > maximum:
        st.session_state.pop(prefix + "_upload_cache", None)
        st.session_state[prefix + "_upload_error"] = "비어 있거나 검사 한도를 넘는 파일은 사용할 수 없습니다."
        return
    st.session_state[prefix + "_upload_cache"] = {"data": data, "name": upload.name}


def _clear_upload(prefix):
    st.session_state.pop(prefix + "_upload_cache", None)
    st.session_state.pop(prefix + "_upload_error", None)
    st.session_state[prefix + "_upload_version"] = st.session_state.get(prefix + "_upload_version", 0) + 1


def _upload(label, prefix, *, types=None, maximum=MAX_FILE_BYTES):
    widget_key = prefix + "_upload_" + str(st.session_state.get(prefix + "_upload_version", 0))
    uploaded = st.file_uploader(label, type=types, key=widget_key,
                                on_change=_upload_changed, args=(prefix, widget_key, maximum))
    if uploaded is not None:
        _upload_changed(prefix, widget_key, maximum)
    error = st.session_state.get(prefix + "_upload_error")
    cached = st.session_state.get(prefix + "_upload_cache")
    if error: st.error(error)
    if cached or error:
        if cached and uploaded is None: st.caption("이전에 선택한 업로드를 메모리에서 유지하고 있어요. 새 파일을 선택하거나 아래에서 제거할 수 있어요.")
        st.button("선택한 업로드 제거", key=prefix + "_upload_remove", on_click=_clear_upload, args=(prefix,))
    return cached, error


def render_text_tool(policy, collect, privacy=True):
    """Inspect text, preview the validated candidate and retain approve/cancel."""
    if st.button("합성 텍스트 불러오기", key="expert_load_text_sample"):
        path = BASE_DIR / "samples" / "dlp_and_rag_sample.txt"
        if path.exists(): st.session_state.paste_input = path.read_text(encoding="utf-8")
        else: st.warning("시연 옵션에서 합성 샘플을 먼저 생성해 주세요.")
    text = st.text_area("검사할 텍스트", key="paste_input", height=230, max_chars=100000,
                        placeholder="검사할 내용을 붙여넣으세요.")
    if st.button("검역 실행", key="expert_text_scan", type="primary", width="stretch"):
        if not text.strip():
            st.info("검사할 텍스트를 입력해 주세요.")
        else:
            st.session_state.paste_result = _collect(collect, SecurityPipeline().scan_text(text, policy))
            st.session_state.paste_input_snapshot = text
            st.session_state.paste_policy_fingerprint = policy_fingerprint(policy)
            st.session_state.paste_decision = "승인 대기"
            st.rerun()
    result = st.session_state.get("paste_result")
    if not result: return None
    snapshot = st.session_state.get("paste_policy_fingerprint")
    current = (sha256(canonical_text_bytes(text)) == result.get("input_sha256")
               and _policy_current(result, policy, snapshot))
    if not current:
        st.warning("입력이나 정책이 바뀌었어요. 현재 내용을 다시 검사하면 승인할 수 있어요.")
        st.session_state.paste_decision = "입력 변경 · 재검역 필요"
    st.markdown("#### 정제 결과 미리보기")
    preview = result.get("sanitized_text")
    st.code(_masked(preview) if privacy else preview or "전달 가능한 텍스트가 없습니다.", language=None)
    with st.expander("원문과 비교", expanded=False):
        if privacy:
            st.caption("민감정보 숨김이 켜져 있어 원문을 표시하지 않아요. 정제 결과를 먼저 확인해 주세요.")
        else:
            st.code(st.session_state.get("paste_input_snapshot", "원문을 보관하지 않았습니다."), language=None)
    allowed = current and _eligible(result) and isinstance(preview, str)
    approve, cancel = st.columns(2)
    if approve.button("안전한 텍스트 사용", key="expert_text_approve", type="primary", disabled=not allowed, width="stretch"):
        st.session_state.paste_decision = "정제된 텍스트 사용 승인"
    if cancel.button("취소", key="cancel_paste", width="stretch"):
        st.session_state.paste_decision = "취소 · 전달 없음"
    st.caption(st.session_state.get("paste_decision", "승인 대기"))
    st.caption("보류·차단·오류 결과는 승인할 수 없어요. 실제 브라우저 입력 전달은 연결된 확장에서 확인할 수 있어요.")
    return result if current else None


def _sample_selection():
    paths = sorted((BASE_DIR / "samples").glob("*")) if (BASE_DIR / "samples").exists() else []
    names = [path.name for path in paths if path.is_file() and path.suffix.lower() in INSPECTED_EXTENSIONS]
    default = names.index("eof_injected_image.png") if "eof_injected_image.png" in names else 0 if names else None
    if "expert_file_sample" in st.session_state and st.session_state.expert_file_sample not in names:
        st.session_state.pop("expert_file_sample", None)
    return st.selectbox("또는 합성 샘플", names, index=None if "expert_file_sample" in st.session_state else default, key="expert_file_sample")


def _file_source(cached, sample_name, error):
    if error: return None, None, False
    if cached: return cached["data"], cached["name"], False
    if not sample_name: return None, None, False
    try:
        path = BASE_DIR / "samples" / sample_name
        if path.stat().st_size > MAX_FILE_BYTES: return None, None, True
        return path.read_bytes(), sample_name, True
    except OSError:
        return None, None, True


def render_file_tool(policy, collect, privacy=True):
    """Inspect the selected bytes and expose only verified, fresh downloads."""
    cached, error = _upload("파일 업로드 · 최대 5 MiB", "expert_file")
    sample_name = _sample_selection()
    st.caption("업로드한 파일을 우선 검사해요. 업로드가 없으면 선택한 합성 샘플을 사용해요.")
    data, filename, synthetic = _file_source(cached, sample_name, error)
    if st.button("파일 검사", key="expert_file_scan", type="primary", disabled=data is None, width="stretch"):
        prior = sha256(data) in st.session_state.get("doc_file_av_detections", set())
        result = SecurityPipeline().scan_file(filename, data, policy, context={"prior_antivirus_detection": prior, "visual_review": True})
        st.session_state.file_result = _collect(collect, result)
        details = result.get("details", {})
        kind = details.get("detected_format") or details.get("file_risk", {}).get("format_hint", "unknown")
        structural = {key: details.get(key) for key in ("valid_end_exclusive", "trailing_start", "trailing_length", "valid_structure")}
        structural["detected_format"] = kind
        if kind in {"hwp", "hwpx", "docx"}: structural["valid_structure"] = result.get("stages", {}).get("A", {}).get("status") == "PASS"
        st.session_state.file_view = {"data": data, "synthetic": synthetic, "inspection": structural,
                                      "extension": filename.rsplit(".", 1)[-1], "policy_fingerprint": policy_fingerprint(policy),
                                      "upload_fingerprint": upload_fingerprint(filename, data, policy, prior_antivirus_detection=prior)}
        st.rerun()
    result, view = st.session_state.get("file_result"), st.session_state.get("file_view")
    if not result or not view: return None
    prior = data is not None and sha256(data) in st.session_state.get("doc_file_av_detections", set())
    current = (data is not None and upload_fingerprint(filename, data, policy, prior_antivirus_detection=prior) == view.get("upload_fingerprint")
               and _policy_current(result, policy, view.get("policy_fingerprint")))
    if not current: st.warning("파일 선택이나 정책이 바뀌었어요. 아래는 이전 결과이며 다운로드하려면 다시 검사해야 해요.")
    inspection = view["inspection"]
    allowed = current and _eligible(result) and isinstance(result.get("clean_bytes"), bytes)
    text_only = inspection.get("detected_format") in {"hwp", "hwpx", "docx"}
    label = "검사한 텍스트 다운로드" if text_only else "EOF 이후 잔여 바이트 절단본 다운로드" if inspection.get("trailing_length") else "검증된 파일 다운로드"
    st.download_button(label, result.get("clean_bytes") if allowed else b"", file_name=result.get("clean_filename", "ai-shield-clean.bin"),
                       mime=result.get("clean_mime_type", "application/octet-stream"), disabled=not allowed,
                       key="expert_file_download", type="primary", width="stretch")
    if text_only:
        st.caption("한글·Word 문서는 검사를 마친 본문을 UTF-8 TXT로 내보내요.")
        with st.expander("검사한 본문 미리보기"):
            st.code(_masked(result.get("sanitized_text")) if privacy else result.get("sanitized_text") or "읽을 수 있는 본문이 없습니다.", language=None)
    elif not allowed: st.caption("현재 결과의 파일 전달을 보류합니다. 판단 근거와 검사 범위를 확인해 주세요.")
    with st.expander("시그니처와 파일 구조", expanded=False):
        report = build_file_report(result)
        for check in report["checks"]:
            st.markdown("**" + check["label"] + " · " + check["state"] + "**")
            st.caption(check["meaning"])
        if report["signature_hex"]: st.caption("형식 시그니처 · " + report["signature_hex"])
        st.caption(report["coverage_note"])
        boundary = inspection.get("valid_end_exclusive")
        st.text("검증된 EOF: " + (str(boundary) if boundary is not None else "미확정") + " · 잔여 바이트: " + str(inspection.get("trailing_length") or 0))
    with st.expander("바이트 상세 · Hex / ASCII", expanded=False):
        near = st.checkbox("검증된 EOF 주변으로 이동", value=True, key="expert_file_near_eof")
        if view["synthetic"] or not privacy:
            st.markdown(hex_html(view["data"], inspection.get("trailing_start"), near_eof=near), unsafe_allow_html=True)
            st.caption("빨간 셀은 검증된 종단 이후 잔여 바이트예요. 위치는 0부터 시작하고 끝 위치는 포함하지 않아요.")
        else:
            st.info("민감정보 숨김이 켜져 있어 일반 업로드의 원시 바이트를 표시하지 않아요.")
    if result.get("clean_bytes") and (view["synthetic"] or not privacy):
        with st.expander("정제 후 바이트 비교", expanded=False):
            st.markdown(hex_html(result["clean_bytes"], near_eof=False), unsafe_allow_html=True)
    return result if current else None


def _rag_source(cached, error, text):
    if error: return None
    if cached:
        try: return cached["data"].decode("utf-8-sig", errors="strict")
        except UnicodeError:
            st.error("UTF-8로 저장한 텍스트 문서만 지원해요.")
            return None
    return text


def render_rag_tool(policy, collect):
    """Quarantine, explicitly register and perform a guarded mock document read."""
    st.caption("사용자 목적: 문서 요약·번역 · 허용 행동: 승인한 문서 읽기 · 쉘·비밀 파일·외부 전송은 차단")
    guard = st.session_state.setdefault("rag_workbench_guard", RuntimeAndPhishingGuard())
    digest = policy_fingerprint(policy)
    if st.session_state.get("rag_workbench_policy") not in {None, digest}:
        guard.clear_documents()
        for key in ("rag_pending", "rag_registration", "rag_read_result"): st.session_state.pop(key, None)
        st.info("정책이 바뀌어 이전 등록과 승인을 해제했어요. 다시 검역해 주세요.")
    st.session_state.rag_workbench_policy = digest
    cached, error = _upload("RAG 문서 · UTF-8 TXT", "rag_document", types=["txt"], maximum=400000)
    st.caption("업로드한 TXT가 있으면 아래 입력창보다 우선해요. 입력창의 문서를 사용하려면 업로드를 제거해 주세요.")
    text = st.text_area("문서 내용", height=210, max_chars=100000, key="rag_document_text", placeholder="CHUNK-01\n업무 문서를 입력하세요.")
    source = _rag_source(cached, error, text)
    if st.button("문서 검역", key="rag_quarantine", type="primary", width="stretch"):
        if not source: st.info("검역할 문서를 입력하거나 UTF-8 TXT 파일을 선택해 주세요.")
        else:
            metadata = guard.register_document(source, policy, require_approval=True)
            result = metadata["scan_result"]
            try:
                row = ReplayAuditLogger().append(result, result["input_length"], policy)
                result["audit_log_id"] = row["log_id"]
                if metadata["verdict"] not in {"ALLOW", "SANITIZE"}: metadata["registration_audit"] = audit_rag_decision(metadata, policy, "QUARANTINE_HELD")
            except Exception:
                guard._pending_documents.clear()
                metadata.update(verdict="ERROR", approval_required=False, reason_codes=["AUDIT_WRITE_FAILED"])
                result.update(verdict="ERROR", can_sanitize=False, clean_bytes=None, audit_status="ERROR")
                result["reason_codes"].append("AUDIT_WRITE_FAILED")
            _collect(collect, result)
            st.session_state.rag_pending = metadata
            for key in ("rag_registration", "rag_read_result"): st.session_state.pop(key, None)
            st.rerun()
    pending = st.session_state.get("rag_pending")
    current = False
    if pending:
        result = pending["scan_result"]
        current = source is not None and sha256(source.encode()) == pending["document_id"] and result.get("ruleset_version") == RULESET_VERSION
        if not current: st.info("문서 내용이나 규칙이 바뀌었어요. 현재 문서를 다시 검역해 주세요.")
        st.markdown("#### 등록할 정제본")
        st.code(_masked(result.get("sanitized_text")), language=None)
        st.caption("본문 검역 결과와 문서 등록 승인은 별도 단계예요.")
        if pending["verdict"] not in {"ALLOW", "SANITIZE"}: st.warning("등록을 보류했어요. 검사 근거를 확인하고 문서를 수정해 주세요.")
        with st.expander("출처 식별값과 청크 미리보기", expanded=False):
            st.code(pending["document_id"], language=None)
            if pending.get("approved_sha256"): st.code(pending["approved_sha256"], language=None)
            st.dataframe(pending.get("chunks", []), hide_index=True, width="stretch")
        allowed = bool(pending.get("approval_required")) and current and _eligible(result)
        if st.button("정제본 승인 및 등록", key="rag_approve", disabled=not allowed, type="primary", width="stretch"):
            registration = guard.approve_document(pending["approval_id"], policy)
            try:
                registration["registration_audit"] = audit_rag_decision(registration, policy, "APPROVED" if registration.get("registered") else "APPROVAL_HELD")
            except Exception:
                guard.clear_documents()
                registration.update(registered=False, verdict="ERROR", reason_codes=["AUDIT_WRITE_FAILED"])
            st.session_state.rag_registration = registration
            st.session_state.pop("rag_read_result", None)
            pending["approval_required"] = False
            st.rerun()
    registration = st.session_state.get("rag_registration")
    if registration:
        if registration.get("registered"):
            st.success("승인한 정제본을 메모리 인덱스에 등록했어요.")
            with st.expander("등록한 청크 목록"):
                st.dataframe(registration["chunks"], column_config={"chunk_id": "청크 ID", "chunk_sha256": "승인된 청크 SHA-256"}, hide_index=True, width="stretch")
            if st.button("등록 문서 읽기 검사", key="rag_read_check", disabled=not current):
                doc = registration["document_id"]
                intent = {"task": "summarize_translate", "allowed_document_ids": [doc]}
                provenance = {"source_document_id": doc, "source_chunk_ids": [registration["chunks"][0]["chunk_id"]]}
                st.session_state.rag_read_result = guard.dispatch_mock(intent, {"tool": "documents.read", "args": {"document_id": doc}}, provenance, policy)
            read = st.session_state.get("rag_read_result")
            if read and current and read["guard"].get("source_document_id") == registration["document_id"]:
                st.info("읽기 검사: " + read["guard"]["verdict"] + " · 실제 외부 도구는 실행하지 않았어요.")
                with st.expander("읽기 권한 검사 상세"): st.json(read)
        else: st.warning("등록을 완료하지 못했어요. 감사 기록과 검사 조건을 확인해 주세요.")
    if st.button("등록 문서·대기 상태 비우기", key="rag_clear"):
        guard.clear_documents()
        for key in ("rag_pending", "rag_registration", "rag_read_result"): st.session_state.pop(key, None)
        st.rerun()
    with st.expander("합성 시나리오로 행동 통제 확인", expanded=False):
        st.caption("공격 호출은 정제 전 합성 청크에서 만든 제안이며 파일·쉘·외부 전송을 실행하지 않아요.")
        if st.button("RAG 모의 시나리오 실행", key="expert_rag_demo", type="primary"):
            rag = RuntimeAndPhishingGuard().demo_scenario(policy, audit=True)
            st.session_state.rag_result = rag
            st.session_state.setdefault("trace_registry", {})[str(uuid.uuid4())] = rag
            st.rerun()
        rag = st.session_state.get("rag_result") or st.session_state.get("demo_session", {}).get("rag")
        if rag:
            for item in rag.get("trace", []):
                check = item.get("guard", {})
                st.text(", ".join(item.get("source_chunk_ids", [])) + " → " + item.get("action", {}).get("tool", "UNKNOWN") + " · " + check.get("verdict", "REVIEW"))
            st.json({"document_id": rag.get("document_id"), "trace": rag.get("trace"), "limitations": rag.get("limitations")}, expanded=False)
    return pending["scan_result"] if pending and current else None


def render_url_tool(policy, collect):
    """Offline URL parsing only; no DNS, browsing or remote reputation queries."""
    st.caption("주소에 접속하지 않고 도메인 경계·사칭 형태·인코딩된 유출 파라미터를 확인해요.")
    url = st.text_input("검사할 URL", placeholder="https://naver.com/", max_chars=8192, key="url_inspection_value")
    submitted = st.button("URL 검사", key="expert_url_scan", type="primary", width="stretch")
    if submitted:
        st.session_state.pop("url_inspection_result", None)
        if not url: st.info("검사할 URL을 입력해 주세요.")
        else:
            try: st.session_state.url_inspection_result = _collect(collect, inspect_url_with_audit(url, policy))
            except Exception: st.error("검사나 감사 기록에 실패했어요. 주소에 접속하거나 입력을 저장하지 않았어요.")
    outcome = st.session_state.get("url_inspection_result")
    if outcome and (sha256(url.encode()) != outcome.get("input_sha256") or not _policy_current(outcome, policy, outcome.get("policy_sha256"))):
        st.info("주소·정책·규칙이 바뀌었어요. URL 검사를 다시 실행해 주세요.")
        outcome = None
    if outcome:
        st.markdown("#### URL에서 확인한 점")
        for reason in outcome.get("reason_codes", []): st.text(URL_REASONS.get(reason, "추가 확인이 필요한 URL 구조입니다."))
        if not outcome.get("reason_codes"): st.text("현재 오프라인 규칙 범위에서 별도 위험 단서를 찾지 못했어요.")
        st.caption("허용 도메인 판정도 외부 전송 권한을 부여하지 않아요. 전체 URL과 파라미터는 감사 로그에 저장하지 않아요.")
    with st.expander("공식 주소와 사칭 주소 비교", expanded=False):
        examples = ["https://naver.com/", "https://nid.naver.com/", "https://nid-naver-security.com/collect", "https://naver.com.evil.test/"]
        st.dataframe([{"합성 비교 주소": value, "엔진 판정": RuntimeAndPhishingGuard().analyze_url(value, policy)["verdict"]} for value in examples], hide_index=True, width="stretch")
    return outcome


def render_audit_tool(policy):
    """Read minimal audit metadata and replay only the existing safe fixture path."""
    audit = ReplayAuditLogger()
    try: rows = audit.read()
    except Exception:
        rows = []
        st.error("감사 로그를 읽지 못했어요. 파일 권한과 무결성을 확인해 주세요.")
    verdict = st.selectbox("판정", ["전체", "ALLOW", "SANITIZE", "BLOCK", "REVIEW", "ERROR"], key="expert_audit_verdict")
    kind = st.selectbox("입력 종류", ["전체"] + sorted({str(row.get("source_type", "")) for row in rows}), key="expert_audit_kind")
    since = st.text_input("시간 · ISO 날짜", placeholder="2026-11-13", key="expert_audit_since")
    filtered = [row for row in rows if (verdict == "전체" or row.get("verdict") == verdict) and (kind == "전체" or row.get("source_type") == kind) and (not since or str(row.get("timestamp", "")).startswith(since))]
    st.caption(str(len(filtered)) + "개 기록 · 원문과 사용자 파일명은 기록하지 않아요.")
    with st.expander("감사 기록 목록", expanded=False):
        st.dataframe([{"시간": row.get("timestamp"), "입력 해시": str(row.get("input_sha256", ""))[:20] + "…", "종류": row.get("source_type"), "판정": row.get("verdict"), "재현": "가능" if row.get("replayable") else "불가", "정책": row.get("policy_version")} for row in filtered], hide_index=True, width="stretch")
    lookup = {row["log_id"]: row for row in filtered if "log_id" in row}
    choices = list(lookup)
    if st.session_state.get("expert_audit_selected") not in choices:
        st.session_state.expert_audit_selected = choices[0] if choices else None
    selected = st.selectbox("재현할 감사 기록", choices, index=None, key="expert_audit_selected",
                            format_func=lambda key: str(lookup[key].get("timestamp", ""))[:19] + " · " + str(lookup[key].get("verdict", "")) + " · " + key[:8])
    if selected: st.caption("내장 합성 입력으로 재현할 수 있어요." if lookup[selected].get("replayable") else "원문 비저장 또는 검사 조건 차이로 재현이 제한돼요.")
    if st.button("공격 재현 실행", key="expert_replay_run", disabled=not selected, type="primary", width="stretch"):
        st.session_state.replay_result = audit.replay_event(selected)
        st.session_state.expert_replay_selection = selected
    replay = st.session_state.get("replay_result")
    if replay and st.session_state.get("expert_replay_selection") == selected:
        if replay.get("match"): st.success("재현 결과가 일치해요. 원래 검사와 같은 결과를 확인했어요.")
        else: st.warning("재현 결과 또는 조건을 확인해 주세요.")
        with st.expander("재현 조건과 상세 결과", expanded=False): st.json(replay)
    st.download_button("비식별 로그 JSON 다운로드", json.dumps(filtered, ensure_ascii=False, indent=2), file_name="ai-shield-audit.json", mime="application/json", key="expert_audit_download", width="stretch")
    st.caption("해시는 동일성 확인용이에요. 완전한 익명화나 실제 브라우저 이벤트 재시험을 뜻하지 않아요.")
    with st.expander("논문 평가 근거 · 실제 합성 측정 결과", expanded=False):
        evaluation = evaluation_summary(policy)
        if not evaluation["available"]: st.info("저장된 평가 보고서가 없어요. 이 화면에서 평가를 자동 실행하지 않아요.")
        else:
            if not evaluation["current"]: st.warning("이전 설정에서 측정한 결과예요. 현재 설정과 구분해 확인해 주세요.")
            st.dataframe([{"평가 항목": card["label"], "측정값": card["value"], "범위": card["detail"]} for card in evaluation["cards"]], hide_index=True, width="stretch")
            st.caption(evaluation["report"].get("scope", "합성 입력 평가"))
    scan_id = lookup.get(selected, {}).get("scan_id")
    result = st.session_state.get("scan_registry", {}).get(scan_id)
    snapshot = st.session_state.get("scan_policy_fingerprints", {}).get(scan_id)
    return result if result and _policy_current(result, policy, snapshot) else None
