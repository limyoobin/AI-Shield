"""Grounded report reading and opt-in local conversation; session memory only."""
from __future__ import annotations

import streamlit as st

from ai_shield.chat.report_assistant import answer_report_question, export_report, prepare_report
from ai_shield.ui.document_ui import esc

QUICK_QUESTIONS = ("왜 주의해야 하나요?", "어떻게 수정하면 되나요?", "검사하지 못한 부분은 뭔가요?")
MAX_TURNS = 6


def _models(key):
    from ai_shield.chat.local_ai import list_local_models
    st.session_state[key + "_models"] = list_local_models(enabled=True)


def _ask(key, report, question, enabled, model):
    history = list(st.session_state.get(key + "_history", []))
    with st.spinner("검사 근거를 확인하고 있어요…"):
        response = answer_report_question(report, question, enabled=enabled, model=model, history=history)
    # Keep only the adapter's redacted question and bounded, validated answer.
    history.append(response)
    st.session_state[key + "_history"] = history[-MAX_TURNS:]


def render_report_workspace(result, policy=None, *, key="doc_review", current=True,
                            review_findings=None, context_coverage=None, ai_state=None, preferred_model=None):
    report = prepare_report(result, policy, review_findings=review_findings,
                            context_coverage=context_coverage, ai_state=ai_state)
    identity_key = key + "_report_identity"
    history_key = key + "_history"
    if st.session_state.get(identity_key) != report["report_id"]:
        st.session_state[identity_key] = report["report_id"]
        st.session_state[history_key] = []
    with st.container(key=key + "_report_workspace"):
        st.markdown('<div class="report-eyebrow">검사 결과 보고서</div>', unsafe_allow_html=True)
        st.markdown("### 검사 결과 상세")
        st.markdown('<div class="report-summary">'+esc(report["summary"])+"</div>", unsafe_allow_html=True)
        if not current:
            st.warning("입력이나 검사 설정이 바뀐 이전 보고서예요. 다시 검사하면 질문을 이어갈 수 있어요.")
            st.session_state[history_key] = []
        evidence_column, conversation_column = st.columns([1.15, 1.2], gap="large")
        with evidence_column:
            st.markdown("#### 판단에 사용한 근거")
            findings = [item for item in report["evidence"] if item["id"] != "E00"]
            if not findings:
                st.info("지원하는 검사 범위에서 별도 탐지 근거가 없어요. 아래 검사 범위도 함께 확인해 주세요.")
            for item in findings[:20]:
                with st.expander(item["id"]+" · "+item["title"], expanded=len(findings) <= 3):
                    st.text(item["explanation"])
                    st.caption(item["location"] + (" · 검토 제안" if item.get("advisory") else " · 보안 규칙"))
                    st.markdown("**확인할 일**")
                    st.text(item["remediation"])
            if len(findings) > 20:
                st.caption("화면에는 처음 20개 근거를 표시해요. 전체 요약은 보고서에서 확인하세요.")
            with st.expander("검사 범위와 한계", expanded=not findings):
                for line in report["coverage"]:
                    st.text(line)
                for line in report["limitations"]:
                    st.caption(line)
            st.download_button("검사 보고서 저장 · TXT", export_report(report),
                               file_name="ai-shield-inspection-report.txt", mime="text/plain",
                               disabled=not current, key=key+"_report_download", width="stretch")
            st.caption("보고서에는 원문·파일명·질문 대화가 포함되지 않아요. 파일 전달 승인을 뜻하지 않아요.")
        with conversation_column:
            st.markdown("#### 결과에 질문하기")
            with st.expander("답변 방식", expanded=False):
                enabled = st.toggle("로컬 AI로 답변받기", value=bool(preferred_model), key=key+"_ai_enabled")
                st.caption("기본은 규칙 기반 안내예요. AI를 켜면 검사 요약과 민감정보를 가린 질문을 이 PC의 Ollama로 전달해요. 문서 원문은 보내지 않아요.")
                model = None
                if enabled:
                    st.button("설치된 모델 확인", key=key+"_discover", on_click=_models, args=(key,))
                    catalogue = st.session_state.get(key+"_models", {})
                    choices = [item["name"] for item in catalogue.get("models", [])]
                    if preferred_model and not catalogue:
                        model = preferred_model
                        st.caption("이 PC의 모델 · " + model)
                    elif choices:
                        model = st.selectbox("답변할 로컬 모델", choices, key=key+"_model")
                    else:
                        st.info(catalogue.get("message", "설치된 모델을 확인해 주세요. 준비되지 않으면 기본 안내로 답변해요."))
            st.caption("로컬 AI 보조 답변" if enabled else "규칙 기반 안내 · AI 생성 답변 아님")
            history = st.session_state.get(history_key, [])
            with st.container(height=350, border=True):
                if not history:
                    with st.chat_message("assistant", avatar=":material/description:"):
                        st.text("탐지 근거와 조치 방법을 질문할 수 있습니다. E01과 같은 근거 번호를 함께 입력하면 해당 항목을 확인합니다.")
                for response in history:
                    with st.chat_message("user", avatar=":material/person:"):
                        st.text(response.get("question_label", "보고서 질문"))
                    with st.chat_message("assistant", avatar=":material/description:"):
                        st.caption("로컬 AI 답변 · 근거를 함께 확인하세요" if response.get("engine") == "ollama-local" else "규칙 기반 안내")
                        st.text(response.get("answer", "답변을 확인하지 못했어요."))
                        citations = response.get("citations", [])
                        if citations:
                            st.caption("참고한 근거 · " + " · ".join(citations))
                        if response.get("fallback_reason"):
                            st.caption("로컬 AI 응답을 사용하지 못해 기본 안내를 표시했어요.")
            for index, question in enumerate(QUICK_QUESTIONS):
                if st.button(question, key=key+"_quick_"+str(index), disabled=not current, width="stretch"):
                    _ask(key, report, question, enabled, model)
                    st.rerun()
            # A report-specific form prevents an unsent question carrying into a different input.
            with st.form(key+"_question_form_"+report["report_id"][:12], clear_on_submit=True):
                question = st.text_input("보고서에 대해 질문하세요", max_chars=500,
                                         placeholder="예: E01은 왜 표시됐고 무엇을 확인해야 하나요?",
                                         disabled=not current)
                submitted = st.form_submit_button("질문 보내기", disabled=not current, width="stretch")
            if submitted and question.strip() and current:
                _ask(key, report, question, enabled, model)
                st.rerun()
            st.caption("답변은 검사 판정이나 다운로드 권한을 바꾸지 않아요. 최근 6개 질문을 이 보고서의 세션에서만 보관해요.")
            if history and st.button("대화 지우기", key=key+"_clear_chat"):
                st.session_state[history_key] = []
                st.rerun()
    return report
