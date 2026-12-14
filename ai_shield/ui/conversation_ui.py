"""File-scoped conversations for the current inspection or a selected download."""
from __future__ import annotations

import streamlit as st

from ai_shield.chat.conversation_report import attach_chat_upload, detach_report, render_attached_report
from ai_shield.chat.local_ai import list_local_models
from ai_shield.watch.download_watch_settings import download_control

_MODEL = "conversation_report_local_model"
_DOWNLOAD = "conversation_download_id"
_STYLE = """
<style>
.st-key-file_conversation {
  width:100%; max-width:800px; min-width:0; margin-inline:auto; padding:0 8px;
  color:var(--ui-ink); font-family:var(--ui-font);
}
.st-key-conversation_header {border-bottom:1px solid var(--ui-line);padding-bottom:14px;row-gap:6px;}
.st-key-conversation_header h1,.st-key-conversation_header h3 {
  font-size:clamp(1.45rem,3vw,2rem)!important; line-height:1.35; letter-spacing:-.035em; margin:0; padding:0; word-break:keep-all;
}
.st-key-conversation_choices button,.st-key-conversation_header button {min-height:42px!important;white-space:nowrap;}
.st-key-conversation_report_quotes,.st-key-conversation_download_quotes {
  padding:14px 18px; border-inline-start:3px solid var(--ui-blue); border-radius:0 10px 10px 0;
  background:var(--ui-panel); gap:5px!important;
}
.st-key-file_conversation [data-testid=stExpander] {margin-block:2px;}
.st-key-file_conversation [data-testid=stChatInput] {border:1px solid var(--ui-line);border-radius:14px;background:var(--ui-panel);}
.st-key-file_conversation [data-testid=stChatInput] > div {background:var(--ui-panel)!important;color:var(--ui-ink);border-color:transparent!important;border-radius:inherit;}
.st-key-file_conversation [data-testid=stChatInput] textarea::placeholder {color:var(--ui-muted)!important;opacity:1;}
.st-key-file_conversation [data-testid=stChatInputFileUploadButton] button {color:var(--ui-blue)!important;min-width:36px;min-height:36px;}
.st-key-file_conversation button[data-testid=stChatInputSubmitButton]:not(:disabled) {color:white!important;background:var(--ui-primary)!important;}
.st-key-file_conversation button[data-testid=stChatInputSubmitButton]:disabled {color:var(--ui-muted)!important;background:var(--ui-disabled)!important;}
.st-key-file_conversation [data-testid="stChatMessage"] {
  background:transparent; padding:12px 0; gap:12px; min-width:0;
}
.st-key-file_conversation [data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarUser"]) {
  background:var(--ui-selected); color:var(--ui-ink); width:fit-content; max-width:86%;
  margin-left:auto; padding:11px 16px; border-radius:17px 17px 3px 17px;
}
.st-key-file_conversation [data-testid="stChatMessageAvatarUser"] {display:none;}
.st-key-file_conversation [data-testid="stChatMessageAvatarAssistant"] {background:var(--ui-primary); color:white;}
.st-key-file_conversation [data-testid="stChatMessageContent"] {min-width:0;}
.st-key-file_conversation [data-testid="stText"] {
  font:400 1rem/1.75 var(--ui-font); color:var(--ui-ink); white-space:pre-wrap; overflow-wrap:anywhere;
}
.st-key-file_conversation [data-testid="stChatInput"]:focus-within {outline:2px solid var(--ui-blue); outline-offset:2px;}
.st-key-file_conversation [data-testid="stChatInput"] textarea {color:var(--ui-ink); font-size:16px;}
@media (max-width:560px) {
  .st-key-file_conversation {padding:0;}
  .st-key-conversation_header {padding-bottom:10px;}
  .st-key-file_conversation [data-testid="stChatMessage"] {gap:8px;}
}
</style>
"""


def _new_chat():
    detach_report()
    for key in (_DOWNLOAD, "conversation_download_turns", "conversation_download_revision",
                "conversation_download_pending", "conversation_intro_turns", "conversation_intro_retry", _MODEL):
        st.session_state.pop(key, None)


def _recent_downloads():
    from ai_shield.ui.download_watch_ui import VERDICTS, is_local_session

    with st.popover("최근 다운로드", icon=":material/download:"):
        if not is_local_session():
            st.caption("다운로드 목록은 파일을 받은 PC에서 열 수 있습니다.")
            return
        from ai_shield.chat.conversation_download import select_download
        from ai_shield.watch.download_watch import get_download_watcher

        rows = {row["review_id"]: row for row in get_download_watcher().snapshot()["results"] if row.get("review_id")}
        if rows:
            selected = st.selectbox("검사한 다운로드", list(rows), index=None, placeholder="파일을 선택하세요",
                                    format_func=lambda item: rows[item]["filename"] + " · " + VERDICTS[rows[item]["verdict"]])
            st.button("이 파일로 대화", key="conversation_select_recent", disabled=selected is None,
                      on_click=select_download, args=(selected,))
        else:
            st.caption("이번 실행에서 검사한 다운로드가 없습니다. 기존 파일은 대화창에 첨부해 주세요.")
        st.button("목록 새로고침", key="conversation_refresh_recent")


def _retry_model():
    st.session_state.pop(_MODEL, None)


def _report_model():
    preferred = download_control.selected_model
    turns = st.session_state.get("conversation_attached_report_turns", [])
    last = turns[-1] if turns else {}
    availability_notices = {
        "AI_MODEL_NOT_LOCAL": "이전 답변에서 선택한 로컬 모델을 사용할 수 없어 설치 목록을 다시 확인했습니다.",
        "AI_MODEL_INVALID": "이전 답변에서 모델을 확인할 수 없어 설치 목록을 다시 확인했습니다.",
        "AI_UNAVAILABLE": "이전 질문을 처리할 때 Ollama 연결이 끊겼습니다. 질문을 다시 보낼 수 있습니다.",
        "AI_HTTP_ERROR": "이전 질문을 로컬 서비스가 처리하지 못했습니다. 질문을 다시 보낼 수 있습니다.",
        "AI_TIMEOUT": "이전 질문의 모델 응답 시간이 초과됐습니다. 질문을 줄여 다시 보낼 수 있습니다.",
    }
    failed_notice = availability_notices.get(last.get("reason_code"), "")
    failure = last.get("_seal") if failed_notice else None
    cached = st.session_state.get(_MODEL)
    if (not isinstance(cached, dict) or cached["preferred"] != preferred
            or (failure and failure != cached["checked_failure"])):
        catalogue = list_local_models(enabled=True)
        names = [item["name"] for item in catalogue.get("models", [])]
        selected = next((name for name in (preferred, "qwen3:1.7b") if name in names),
                        next(iter(names), None))
        notice = ""
        if not selected:
            # The catalogue adapter returns fixed Korean messages for connection,
            # timeout, validation and empty-inventory outcomes.
            notice = catalogue.get("message") or "이 PC에서 사용할 수 있는 로컬 모델을 찾지 못했습니다."
        elif preferred and selected != preferred:
            notice = f"설정한 모델이 설치 목록에 없어 {selected} 모델을 사용합니다."
        cached = {"preferred": preferred, "selected": selected, "notice": notice, "checked_failure": failure}
        st.session_state[_MODEL] = cached
    if not failure:
        cached["checked_failure"] = None
    cached["last_issue"] = failed_notice
    return cached["selected"]


def _conversation_start():
    from ai_shield.chat.conversation_model import answer_chat
    from ai_shield.shared import load_policy
    from ai_shield.web.web_advisor import _mask

    turns = st.session_state.get("conversation_intro_turns", [])
    with st.container(key="conversation_header", horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
        st.title("AI 대화", anchor=False, width="content")
        with st.container(key="conversation_choices", horizontal=True, width="content"):
            _recent_downloads()
            if turns or st.session_state.get("conversation_intro_retry"):
                st.button("새 대화", key="conversation_intro_new", on_click=_new_chat)
    if not turns:
        st.write("질문을 보내거나, 입력창 왼쪽의 +로 검사할 파일을 첨부하세요.")
    for turn in turns:
        with st.chat_message("user"):
            st.text(turn["question"])
        with st.chat_message("assistant"):
            st.caption("로컬 AI · " + turn["model"] if turn["model"] else "기본 보안 안내")
            st.text(turn["answer"])
            if turn.get("notice"):
                st.caption(turn["notice"])
    pending = st.session_state.get("conversation_intro_retry")
    retry = False
    if pending:
        st.text(pending["question"])
        st.warning(pending["notice"])
        retry = st.button("다시 시도", key="conversation_intro_retry_button")
    message = st.chat_input("질문 또는 파일 첨부", key="conversation_composer",
                            accept_file=True, max_upload_size=5, max_chars=500)
    if not turns:
        st.caption("이 PC에서 처리 · 첨부 파일 최대 5 MiB")
    if not message and not retry:
        return
    question = _mask(message.text.strip()) if message else pending["question"]
    if message and message.files:
        with st.spinner("첨부한 파일을 이 PC에서 검사하고 있습니다…"):
            error = attach_chat_upload(message.files[0], load_policy(), _report_model())
        if error:
            st.warning(error)
            return
        if question:
            report_id = st.session_state.conversation_attached_report["report"]["report_id"]
            st.session_state.conversation_first_file_question = (report_id, question)
        st.rerun()
    if question:
        with st.chat_message("user"):
            st.text(question)
        with st.spinner("이 PC의 모델이 답변하고 있습니다…"):
            result = answer_chat(question, turns, preferred_model=download_control.selected_model)
        if result["ok"]:
            st.session_state.conversation_intro_turns = (turns + [{"question": question, "answer": result["answer"],
                                                                   "model": result["model"], "notice": result["notice"]}])[-8:]
            st.session_state.pop("conversation_intro_retry", None)
        else:
            st.session_state.conversation_intro_retry = {"question": question, "notice": result["notice"]}
        st.rerun()


def render_conversation():
    st.html(_STYLE)
    with st.container(key="file_conversation"):
        if _DOWNLOAD in st.session_state:
            from ai_shield.ui.download_watch_ui import is_local_session

            if is_local_session():
                from ai_shield.chat.conversation_download import render_attached_download

                render_attached_download(on_new_chat=_new_chat)
                return
            _new_chat()
            st.warning("다운로드 검사 결과는 파일을 받은 PC에서 열어 주세요.")
        if st.session_state.get("conversation_attached_report") is not None:
            model = _report_model()
            if render_attached_report(model, on_new_chat=_new_chat):
                if st.session_state.get("conversation_attached_report") is not None:
                    selection = st.session_state[_MODEL]
                    notice = selection["notice"] or selection["last_issue"]
                    if notice:
                        st.caption(notice)
                        st.button("로컬 모델 다시 확인", key="conversation_retry_model", on_click=_retry_model)
                return
        _conversation_start()
