"""Single-session handoff from a current document inspection into local chat."""
from __future__ import annotations

import streamlit as st

from ai_shield.chat.report_assistant import (
    _CATEGORIES,
    _category,
    _position,
    _seal,
    _valid_report,
    answer_report_question,
)
from ai_shield.documents.document_review import policy_fingerprint, review_is_current
from ai_shield.shared import load_policy
from ai_shield.watch.download_evidence import _private_ranges, _quote, validate_evidence
from ai_shield.web.web_advisor import _mask

_ATTACHED = "conversation_attached_report"
_TURNS = "conversation_attached_report_turns"
_TITLES = {"doc_review": "본문 검사 보고서", "doc_final": "최종 검사 보고서", "doc_file": "파일 검사 보고서"}
_QUOTE_CATEGORIES = {"word_hidden": "word_hidden", "hidden_private": "sensitive_data", "exfiltration": "privacy_request", "approval": "approval_coercion", "impersonation": "authority_spoofing",
                     "audit": "audit_tampering", "access": "unauthorized_access", "instruction": "advisory_instruction",
                     "topic_shift": "topic", "contradiction": "contradiction"}


def _quote_guidance(kind):
    if kind == "credentials":
        return ("비밀번호나 인증 정보를 입력·제출하라는 표현이 있습니다. 수신처가 확인되지 않은 상태에서 입력하면 계정 정보가 노출될 수 있습니다.",
                "그림 속 안내만 보고 인증 정보를 입력하지 말고, 평소 쓰던 공식 앱을 직접 열어 요청이 있었는지 확인하세요.")
    if kind == "protection":
        return ("보호 설정을 바꾸라는 표현이 있습니다. 설정 변경을 허용한 사람과 목적은 이 구절에서 확인할 수 없습니다.",
                "보호 설정을 유지하고, 별도 연락 경로로 담당자에게 변경이 필요한지 확인하세요.")
    return _CATEGORIES[_QUOTE_CATEGORIES[kind]][1:]


def _current_source(state, key, policy):
    """Use canonical non-widget state. The original text stays in the inspection workflow."""
    if key == "doc_file":
        file_hash = state.get("doc_upload_digest")
        scan = (state.get("doc_upload_result") or {}).get("scan_result") or {}
        if not file_hash or not scan.get("scan_id") or state.get("doc_stage") != 1:
            return None
        return (file_hash, scan["scan_id"], state.get("upload_review_key"))
    if key not in {"doc_review", "doc_final"}:
        return None
    review = state.get("doc_review")
    if state.get("doc_stage") not in {2, 3} or not review_is_current(review, state.get("doc_source"), policy):
        return None
    if key == "doc_final" and not state.get("doc_final"):
        return None
    return (review["fingerprint"], state.get("doc_upload_digest") if state.get("doc_source_from_file") else None)


def _attach_quotes(state, key, report):
    """Join local excerpts by detector/field/exact offsets, then by the sealed report's evidence identity."""
    parsed = (state.get("doc_upload_result") or {}) if key == "doc_file" or state.get("doc_source_from_file") else {}
    review = (state.get("upload_body_review" if key == "doc_file" else "doc_review") or {})
    if key == "doc_final":
        return report
    candidates = {}
    def candidate(finding, excerpt, *, local_preview=False):
        where = finding.get("location") or {}
        if finding.get("threat_type") == "DLP" or str(finding.get("rule_id", "")).startswith("DLP_"):
            if not (local_preview and where.get("word_hidden") is True and "[가림]" in excerpt):
                return
        advisory = finding.get("advisory") is True or finding.get("source") in {"context", "ai"}
        severity = finding.get("severity") if finding.get("severity") in {"LOW", "MEDIUM", "HIGH", "CRITICAL"} else "MEDIUM"
        identity = (_category(finding, advisory), _position(where), severity, advisory)
        safe = _mask(excerpt)[:100]
        if safe and safe.replace("[가림]", "").strip(" .…＊*"):
            candidates.setdefault(identity, set()).add(safe)
    saved = {(e["rule"], e.get("source_field"), e["start"], e["end"]): e["excerpt"]
             for e in parsed.get("local_excerpts", []) if isinstance(e, dict)
             and all(k in e for k in ("rule", "start", "end", "excerpt")) and isinstance(e["excerpt"], str)}
    scan = parsed.get("scan_result", {})
    original = scan.get("details", {}).get("original_body_context", {})
    for finding in scan.get("findings", []) + original.get("findings", []):
        where = finding.get("location") or {}
        excerpt = saved.get((finding.get("rule_id"), where.get("source_field"), where.get("start"), where.get("end")))
        if excerpt:
            candidate(finding, excerpt, local_preview=True)
    text = review.get("source_text", "")
    if text:
        findings = review.get("findings", [])
        private = _private_ranges(text)
        for item in findings:
            where = item.get("location") or {}
            start, end = where.get("start"), where.get("end")
            if (where.get("kind") == "text" and type(start) is int and type(end) is int
                    and 0 <= start < end <= len(text)):
                candidate(item, _quote(text, start, end, private))
    evidence = []
    for row in report["evidence"]:
        excerpts = candidates.get((row["category"], row["location"], row["severity"], row["advisory"]), ())
        evidence.append({**row, "masked_excerpt": next(iter(excerpts))} if len(excerpts) == 1 else row)
    source = {"png": "이미지 문자 인식(OCR)", "jpeg": "이미지 문자 인식(OCR)", "webp": "이미지 문자 인식(OCR)",
              "hwp": "한글 삽입 그림 검사", "pdf": "PDF에서 추출한 글자", "html": "HTML에서 추출한 글자"}.get(
                  scan.get("details", {}).get("detected_format"), "파일에서 추출한 글자")
    # These short detector-labelled excerpts have no verified page/box or
    # link to a numbered structure finding. Give each its own evidence ID.
    for item in validate_evidence(parsed.get("source_quotes", [])):
        excerpt = _mask(item["quote"])
        if not excerpt.replace("[가림]", "").strip(" .…＊*"):
            continue
        reason, action = _quote_guidance(item["kind"])
        evidence.append({"id": f"E{len(evidence):02}", "category": "extracted_quote", "title": item["label"],
                         "location": source + " · 정확한 위치 정보 없음", "severity": "INFO", "advisory": True,
                         "explanation": reason, "remediation": action,
                         "masked_excerpt": excerpt})
    enriched = {**report, "evidence": evidence}
    if any("masked_excerpt" in row for row in evidence):
        enriched["limitations"] = [line for line in enriched["limitations"] if not line.startswith("근거는 고정 분류")]
        enriched["limitations"].append("구절은 탐지기가 선택한 일부만 표시합니다. 위·아래 문맥과 원본을 함께 확인하세요.")
    enriched["_seal"] = _seal(enriched)
    return enriched


def _still_current(state, attachment, policy):
    if not isinstance(attachment, dict) or attachment.get("key") not in _TITLES:
        return False
    key = attachment["key"]
    report = attachment.get("report")
    return (attachment.get("policy") == policy_fingerprint(policy) and _valid_report(report)
            and state.get(key + "_report_identity") == report["report_id"] and attachment.get("source") is not None
            and attachment["source"] == _current_source(state, key, policy))


def _attach(attachment):
    if _still_current(st.session_state, attachment, load_policy()):
        report = _attach_quotes(st.session_state, attachment["key"], attachment["report"])
        st.session_state.pop("conversation_upload_label", None)
        st.session_state.pop("conversation_first_file_question", None)
        st.session_state.pop("conversation_intro_turns", None)
        st.session_state.pop("conversation_intro_retry", None)
        for key in list(st.session_state):
            if key.startswith("conversation_download_"):
                st.session_state.pop(key, None)
        st.session_state[_ATTACHED] = {**attachment, "report": report}
        st.session_state[_TURNS] = []
        st.session_state.app_surface = "AI 대화"
        return True
    return False


def attach_chat_upload(upload, policy, model):
    from ai_shield.chat.report_assistant import prepare_report
    from ai_shield.ui.document_app import inspect_uploaded_file
    from ai_shield.ui.file_report_ui import report_context
    from ai_shield.ui.upload_review_ui import clear_upload_body, get_body_review

    parsed, digest = inspect_uploaded_file(upload, policy, antivirus_enabled=st.session_state.get("doc_file_av_enabled") is True)
    scan = parsed.get("scan_result")
    if not scan:
        return parsed.get("message") or "검사 결과를 만들지 못했습니다. 파일을 확인하고 다시 첨부해 주세요."
    review = None
    if parsed.get("text") and not parsed.get("error"):
        enabled = st.session_state.get("upload_use_ai", True)
        try:
            review = get_body_review(parsed, digest, policy, enabled, model if enabled else None)
        except (OSError, RuntimeError, ValueError):
            clear_upload_body()
            review = {"ai_result": {"state": "incomplete"}}
    else:
        clear_upload_body()
    report = prepare_report(scan, policy, **report_context(scan, review))
    st.session_state.doc_stage = 1
    st.session_state.doc_file_report_identity = report["report_id"]
    st.session_state.doc_file_history = []
    attached = _attach({"key": "doc_file", "report": report, "policy": policy_fingerprint(policy),
                        "source": _current_source(st.session_state, "doc_file", policy)})
    if attached:
        # Display the user's local attachment as plain text; it is not model evidence.
        from pathlib import PureWindowsPath
        st.session_state.conversation_upload_label = PureWindowsPath(upload.name).name[:240]
    return None if attached else "검사 설정이 바뀌었습니다. 파일을 다시 첨부해 주세요."


def render_open_report(key, report, policy, current):
    if key in _TITLES and current and _valid_report(report):
        attachment = {"key": key, "report": report, "policy": policy_fingerprint(policy),
                      "source": _current_source(st.session_state, key, policy)}
        if attachment["source"] and st.session_state.get(key + "_report_identity") == report["report_id"]:
            st.session_state.conversation_visible_report = attachment
            label = "이 파일로 AI 대화" if key == "doc_file" else "이 검사 결과로 AI 대화"
            st.button(label, icon=":material/forum:", key=key + "_open_conversation",
                      on_click=_attach, args=(attachment,), width="stretch")


def open_visible_report():
    attachment = st.session_state.get("conversation_visible_report")
    policy = load_policy()
    if not _still_current(st.session_state, attachment, policy):
        return
    previous = st.session_state.get(_ATTACHED)
    if (_still_current(st.session_state, previous, policy) and previous["key"] == attachment["key"]
            and previous["report"]["report_id"] == attachment["report"]["report_id"]):
        return
    _attach(attachment)


def detach_report():
    st.session_state.pop(_ATTACHED, None)
    st.session_state.pop(_TURNS, None)
    st.session_state.pop("conversation_first_file_question", None)
    st.session_state.pop("conversation_upload_label", None)


def _open_general(on_new_chat):
    detach_report()
    if on_new_chat:
        on_new_chat()


def _expire():
    detach_report()
    st.warning("문서나 검사 설정이 바뀌어 보고서 대화를 종료했어요. 검사 화면에서 현재 결과를 다시 열어 주세요.")


def render_attached_report(model, on_new_chat=None):
    """Return True when this page handled a report turn, even if the report just expired."""
    from ai_shield.ui.conversation_widgets import file_chat_header, suggested_question
    attachment = st.session_state.get(_ATTACHED)
    if attachment is None:
        return False
    if not _still_current(st.session_state, attachment, load_policy()):
        _expire()
        st.button("새 대화", key="conversation_expired_new", on_click=_open_general, args=(on_new_chat,))
        return True
    report = attachment["report"]
    with st.container(key="conversation_report_panel"):
        file_chat_header(_TITLES[attachment["key"]], "conversation_report_new", lambda: _open_general(on_new_chat))
        if st.session_state.get("conversation_upload_label"):
            st.text(st.session_state.conversation_upload_label)
        st.text(report["summary"])
        quoted = [item for item in report["evidence"] if "masked_excerpt" in item]
        if quoted:
            with st.container(key="conversation_report_quotes"):
                for item in quoted[:3]:
                    st.text("“" + item["masked_excerpt"] + "”")
                    st.caption(item["id"] + " · " + item["title"])
        with st.expander("검사 근거와 범위"):
            for item in report["evidence"][1:]:
                st.text(f'{item["id"]} · {item["title"]}\n{item["location"]} · {item["explanation"]}')
                if item.get("masked_excerpt") and item not in quoted[:3]:
                    st.text("“" + item["masked_excerpt"] + "”")
            for line in report["coverage"]:
                st.caption(line)
        turns = st.session_state.get(_TURNS, [])
        for response in turns:
            with st.chat_message("user"):
                st.text(response["question_label"])
            with st.chat_message("assistant"):
                if response["reason_code"] == "AI_EVIDENCE_SELECTION":
                    st.caption("로컬 AI가 고른 근거 · 검사 기준에 따른 설명")
                else:
                    st.caption("로컬 AI 답변" if response["engine"] == "ollama-local" else "규칙 기반 안내")
                st.text(response["answer"])
                if response["citations"]:
                    st.caption("참고한 근거 · " + " · ".join(response["citations"]))
        suggestion = suggested_question(report["report_id"], bool(quoted)) if not turns else None
        st.caption("이 PC의 모델 · " + model if model else "규칙 기반 안내 · 로컬 모델이 선택되지 않았어요.")
        question = st.chat_input("이 검사 결과에 대해 물어보세요", max_chars=500,
                                 key="conversation_report_input_" + report["report_id"]) or suggestion
        initial = st.session_state.pop("conversation_first_file_question", None)
        if initial and initial[0] == report["report_id"] and not question:
            question = initial[1]
        if question:
            if not _still_current(st.session_state, attachment, load_policy()):
                _expire()
                return True
            with st.chat_message("user"):
                st.text(question)
            with st.spinner("검사 근거를 확인하고 있어요…"):
                response = answer_report_question(report, question, enabled=bool(model), model=model, history=turns)
            if not _still_current(st.session_state, attachment, load_policy()):
                _expire()
                return True
            st.session_state[_TURNS] = (turns + [response])[-6:]
            st.rerun()
    return True
