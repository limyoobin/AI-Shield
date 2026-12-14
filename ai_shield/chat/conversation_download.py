"""Question and answer about one in-memory download inspection."""
import json
import re

import streamlit as st

from ai_shield.ui.download_watch_ui import VERDICTS, is_local_session
from ai_shield.watch.download_watch import get_download_watcher
from ai_shield.watch.download_watch_settings import download_control


def select_download(review_id):
    if not isinstance(review_id, str) or not re.fullmatch(r"[0-9a-f]{32}", review_id):
        return
    from ai_shield.chat.conversation_report import detach_report
    detach_report()
    st.session_state.pop("conversation_intro_turns", None)
    st.session_state.pop("conversation_intro_retry", None)
    if st.session_state.get("conversation_download_id") != review_id:
        for key in list(st.session_state):
            if key.startswith("conversation_download_"):
                st.session_state.pop(key)
    st.session_state.conversation_download_id = review_id
    st.session_state.app_surface = "AI 대화"


def _find(review_id):
    state = get_download_watcher().snapshot()
    return next((row for row in state["results"] if row.get("review_id") == review_id), None)


def _revision(row):
    # The background AI pass can add findings to this same scan. Ignore
    # transport changes (e.g. Windows accepting the toast) when binding turns.
    from ai_shield.chat.conversation_model import prepare_download_context
    return json.dumps(prepare_download_context(row), ensure_ascii=False, sort_keys=True)


def _forget_turns():
    for key in ("conversation_download_turns", "conversation_download_revision", "conversation_download_pending"):
        st.session_state.pop(key, None)


def render_attached_download(*, on_new_chat):
    from ai_shield.ui.conversation_widgets import file_chat_header, suggested_question
    if not is_local_session():
        st.info("다운로드 상담은 이 PC의 AI Shield에서 열어 주세요.")
        return
    from ai_shield.chat.conversation_model import answer_chat, prepare_download_context
    from ai_shield.web.web_advisor import _mask

    review_id = st.session_state.get("conversation_download_id")
    row = _find(review_id)
    with st.container(key="download_chat"):
        file_chat_header("다운로드 파일 상담", "download_chat_new", on_new_chat)
        if not row:
            _forget_turns()
            st.info("이 검사가 최근 목록에서 지워졌습니다. 새 대화에서 최근 다운로드를 선택하거나 파일을 업로드해 주세요.")
            return
        revision = _revision(row)
        if revision != st.session_state.get("conversation_download_revision"):
            _forget_turns()
            st.session_state.conversation_download_revision = revision
        st.text(row["filename"])
        st.caption(row["time"][:19].replace("T", " ") + " 검사 · " + VERDICTS[row["verdict"]] + " · 이 PC에서만 대화")
        context = prepare_download_context(row)
        findings = context["findings"]
        def render_finding(item):
            if item["quote"]:
                st.text("“" + item["quote"] + "”")
            st.caption(item["id"] + " · " + item["title"])
            st.text(item["meaning"])
        if findings:
            with st.container(key="conversation_download_quotes"):
                for item in findings[:2]:
                    render_finding(item)
        from ai_shield.watch.download_advisor import advise_download
        st.markdown("**먼저 할 일**")
        st.text(advise_download(row, "next")["message"])
        with st.expander("검사 근거와 범위" if len(findings) > 2 else "검사 범위"):
            for item in findings[2:]:
                render_finding(item)
            for line in context["coverage"]:
                st.text(line)
        turns = st.session_state.get("conversation_download_turns", [])
        for turn in turns:
            with st.chat_message("user"):
                st.text(turn["question"])
            with st.chat_message("assistant"):
                st.caption("검사 판정 안내" if turn.get("source") == "inspection" else "로컬 AI 답변")
                st.text(turn["answer"])
                if turn.get("notice"):
                    st.caption(turn["notice"])
        pending = st.session_state.get("conversation_download_pending")
        retry = False
        if pending:
            st.text(pending["question"])
            st.warning(pending["notice"])
            retry = st.button("다시 시도", key="download_chat_retry")
        suggestion = suggested_question(review_id, any(item["quote"] for item in findings)) if not turns and not pending else None
        question = st.chat_input("이 파일의 의심 구절이나 검사 결과에 대해 물어보세요", key="download_chat_input", max_chars=1500) or suggestion
        if retry:
            question = pending["question"]
        if question and question.strip():
            question = _mask(question.strip())
            with st.chat_message("user"):
                st.text(question)
            with st.spinner("이 파일에서 찾은 근거를 확인하고 있어요…"):
                result = answer_chat(question, turns, preferred_model=download_control.selected_model, evidence=row)
            current = _find(review_id)
            if current and _revision(current) == revision:
                if result["ok"]:
                    turn = {"question": question, "answer": result["answer"], "notice": result["notice"],
                            "source": "inspection" if result.get("model") == "" else "local-llm"}
                    st.session_state.conversation_download_turns = (turns + [turn])[-12:]
                    st.session_state.pop("conversation_download_pending", None)
                else:
                    st.session_state.conversation_download_pending = {"question": question, "notice": result["notice"]}
            elif current:
                _forget_turns()
                st.session_state.conversation_download_revision = _revision(current)
                st.session_state.conversation_download_pending = {
                    "question": question, "notice": "추가 검사 결과가 도착했습니다. 다시 시도하면 새 근거로 답합니다."}
            st.rerun()
