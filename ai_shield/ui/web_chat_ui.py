"""Session-local chat for questions about suspicious websites and Firefox warnings."""
import re
from dataclasses import dataclass

import streamlit as st

from ai_shield.chat.local_ai import list_local_models
from ai_shield.watch.download_watch_settings import download_control

_HISTORY = "web_chat_history"
_DRAFT = "web_chat_draft"
_PREVIEW = "web_chat_cloud_preview"
_CONFIRMED = "web_chat_free_tier_confirmed"
_LIMIT = 6
_WARNING_QUESTIONS = {
    "brand": "은행이나 네이버를 사칭할 수 있다는 경고가 떴어요. 무엇을 확인할까요?",
    "http": "HTTP 연결 경고가 떴어요. 이 페이지에서 주의할 점은 무엇인가요?",
    "authority": "주소에 사용자 정보가 포함됐다는 경고가 떴어요. 실제 사이트는 어떻게 확인하나요?",
}

@dataclass(frozen=True)
class _Provider:
    code: str
    name: str
    key_url: str
    description: str
    free_tier: str

    def key(self, suffix):
        return f"web_chat_{self.code}_{suffix}"


_PROVIDERS = {
    "Cloudflare": _Provider(
        "cloudflare", "Cloudflare", "https://developers.cloudflare.com/workers-ai/get-started/rest-api/",
        "무료 사용량을 우선하면 IBM Granite 4.0 H Micro로 시작해 보세요. 계정당 하루 10,000 Neurons를 "
        "쓸 수 있습니다. 질문과 답변의 길이에 따라 소모량이 달라집니다. "
        "[Cloudflare 무료 한도](https://developers.cloudflare.com/workers-ai/platform/pricing/)",
        "이 계정이 Workers Free 플랜임을 확인했습니다."),
    "Groq": _Provider(
        "groq", "Groq", "https://console.groq.com/keys",
        "GPT-OSS 120B의 공개 무료 한도는 하루 1,000회·20만 토큰, 분당 30회·8천 토큰입니다. "
        "실제 한도는 계정에 따라 달라질 수 있습니다. [내 Groq 한도](https://console.groq.com/settings/organization/limits) · "
        "[공개 한도](https://console.groq.com/docs/rate-limits)",
        "이 키의 Groq 조직이 Free Plan임을 확인했습니다."),
    "Google Gemini": _Provider(
        "gemini", "Gemini", "https://aistudio.google.com/api-keys",
        "Gemini 3.1 Flash-Lite의 무료 한도는 프로젝트별로 확인할 수 있습니다. 무료 서비스의 질문과 답변은 "
        "Google 제품 개선에 사용될 수 있습니다. [한도 안내](https://ai.google.dev/gemini-api/docs/rate-limits) · "
        "[Google 이용약관](https://ai.google.dev/gemini-api/terms)",
        "이 키의 프로젝트가 결제 계정이 없는 Free Tier임을 확인했습니다."),
}


def _clear(history_key, draft_key):
    st.session_state.pop(history_key, None)
    st.session_state.pop(_PREVIEW, None)
    st.session_state.pop("web_chat_error", None)
    st.session_state[draft_key] = ""


def _store(history_key, response):
    previous = st.session_state.get(history_key, [])
    turn = {key: response[key] for key in ("question", "answer", "engine", "state", "notice", "address_checks")}
    st.session_state[history_key] = (previous + [turn])[-_LIMIT:]


def _submit(model):
    from ai_shield.web.web_advisor import answer_web_question

    text = st.session_state.get(_DRAFT, "").strip()
    st.session_state[_DRAFT] = ""
    st.session_state.pop("web_chat_error", None)
    if not text:
        st.session_state.web_chat_error = "질문을 입력해 주세요."
        return
    previous = st.session_state.get(_HISTORY, [])[-_LIMIT:]
    try:
        with st.spinner("질문을 확인하고 있어요…"):
            response = answer_web_question(text, history=previous, model=model, enabled=bool(model))
    except Exception:
        # Exceptions may carry the input, endpoint or untrusted model output.
        st.session_state.web_chat_error = "답변을 준비하지 못했습니다. 질문을 다시 입력해 주세요."
        return
    _store(_HISTORY, response)


def _show_history(history):
    labels = {"local-llm": "로컬 AI 답변", "gemini": "Gemini 답변", "groq": "Groq 답변", "cloudflare": "Cloudflare 답변"}
    for turn in history:
        with st.chat_message("user"):
            st.text(turn["question"])
        with st.chat_message("assistant"):
            st.caption(labels.get(turn["engine"], "기본 보안 안내"))
            for check in turn["address_checks"]:
                st.text(check)
            st.text(turn["answer"])
            if turn["notice"]:
                st.caption(turn["notice"])


def _local_chat():
    st.caption("방문 기록을 읽지 않습니다. 직접 입력한 주소는 이 PC에서 검사하고 가립니다. 최근 대화 6건은 현재 세션에서 볼 수 있습니다.")
    model = download_control.selected_model
    if not model:
        if st.button("이 PC의 AI 모델 찾기", key="web_chat_discover"):
            catalogue = list_local_models(enabled=True)
            st.session_state.web_chat_models = [item["name"] for item in catalogue.get("models", [])]
            st.session_state.web_chat_model_status = catalogue.get("message", "")
        models = st.session_state.get("web_chat_models", [])
        if models:
            model = st.selectbox("답변할 로컬 모델", models, key="web_chat_model")
        elif st.session_state.get("web_chat_model_status"):
            st.caption(st.session_state.web_chat_model_status)
    st.caption("이 PC의 모델 · " + model if model else "현재 답변 방식 · 기본 보안 안내")
    history = st.session_state.get(_HISTORY, [])
    _show_history(history)
    if not st.session_state.get("web_chat_seeded"):
        warning = st.query_params.get("warning", "")
        st.session_state[_DRAFT] = "" if history else _WARNING_QUESTIONS.get(warning, "")
        st.session_state.web_chat_seeded = True
    with st.form("web_chat_form", clear_on_submit=True):
        st.text_area("웹 보안 질문", key=_DRAFT, max_chars=1500, height=90,
                     placeholder="예: 문자로 받은 은행 로그인 링크를 눌렀어요. 지금 뭘 하면 될까요?")
        st.form_submit_button("질문 보내기", key="web_chat_send", type="primary",
                              on_click=_submit, args=(model,))
    if history:
        st.button("대화 지우기", key="web_chat_clear", on_click=_clear, args=(_HISTORY, _DRAFT))


def _reset_confirmation():
    st.session_state[_CONFIRMED] = False


def _switch_engine():
    for key in (_PREVIEW, _DRAFT, "web_chat_error"):
        st.session_state.pop(key, None)
    for provider in _PROVIDERS.values():
        st.session_state.pop(provider.key("draft"), None)
        st.session_state.pop(provider.key("key"), None)
    st.session_state.pop("web_chat_cloudflare_account", None)
    _reset_confirmation()


def _prepare_cloud(provider):
    from ai_shield.web.gemini_advisor import prepare_gemini_question

    question = st.session_state.get(provider.key("draft"), "").strip()
    st.session_state[provider.key("draft")] = ""
    credentials = [st.session_state.get(provider.key("key"), "").strip()]
    if provider.code == "cloudflare":
        credentials.append(st.session_state.get("web_chat_cloudflare_account", "").strip())
    for credential in credentials:
        if len(credential) >= 8:
            question = question.replace(credential, "[가림]")
    st.session_state.pop("web_chat_error", None)
    prepared = prepare_gemini_question(question, st.session_state.get(provider.key("history"), []), provider=provider.code)
    if prepared["state"] == "invalid":
        st.session_state.web_chat_error = "질문을 1~1,500자로 입력해 주세요."
        return
    st.session_state[_PREVIEW] = prepared


def _send_cloud(provider):
    from ai_shield.web.gemini_advisor import answer_gemini_question

    preview = st.session_state.pop(_PREVIEW, None)
    key = st.session_state.get(provider.key("key"), "").strip()
    confirmed = st.session_state.get(_CONFIRMED) is True
    selected = _PROVIDERS.get(st.session_state.get("web_chat_engine"))
    if selected != provider or not preview or preview["provider"] != provider.code or not key or not confirmed:
        return
    account_args = {}
    if provider.code == "cloudflare":
        account_id = st.session_state.get("web_chat_cloudflare_account", "").strip()
        if not re.fullmatch(r"[a-fA-F0-9]{32}", account_id):
            return
        account_args["account_id"] = account_id
    try:
        with st.spinner(f"{provider.name} 답변을 기다리고 있어요…"):
            response = answer_gemini_question(preview, api_key=key, free_tier_confirmed=True,
                                              provider=provider.code, **account_args)
    except Exception:
        st.session_state.web_chat_error = f"{provider.name}에 연결하지 못했습니다. 이 PC에서도 질문할 수 있습니다."
        return
    _store(provider.key("history"), response)


def _cancel_preview(provider):
    st.session_state.pop(_PREVIEW, None)
    st.session_state[provider.key("draft")] = ""


def _cloud_chat(provider):
    name = provider.name
    st.caption(provider.description)
    with st.expander(f"{name} API 키와 무료 등급 설정", expanded=not st.session_state.get(_CONFIRMED)):
        st.caption(f"인증 정보는 현재 세션에서만 보관합니다. 서비스 콘솔에서 무료 등급을 직접 확인해 주세요. "
                   f"[{name} 인증 정보 설정]({provider.key_url})")
        key_label = "Cloudflare API 토큰" if provider.code == "cloudflare" else f"{name} API 키"
        st.text_input(key_label, type="password", key=provider.key("key"), max_chars=512,
                      on_change=_reset_confirmation)
        credentials_ready = bool(st.session_state.get(provider.key("key"), "").strip())
        if provider.code == "cloudflare":
            account_id = st.text_input("Cloudflare 계정 ID", type="password", key="web_chat_cloudflare_account",
                                       max_chars=32, on_change=_reset_confirmation, help="16진수 32자리")
            credentials_ready = credentials_ready and bool(re.fullmatch(r"[a-fA-F0-9]{32}", account_id.strip()))
        st.checkbox(provider.free_tier, key=_CONFIRMED, disabled=not credentials_ready)
    history = st.session_state.get(provider.key("history"), [])
    _show_history(history)
    preview = st.session_state.get(_PREVIEW)
    if preview is None:
        with st.form(provider.key("form"), clear_on_submit=True):
            st.text_area(f"{name}에 물어볼 질문", key=provider.key("draft"), max_chars=1500, height=90,
                         placeholder="민감한 정보는 제외하고 상황을 설명해 주세요.")
            st.form_submit_button("전송 내용 미리보기", key="web_chat_preview", on_click=_prepare_cloud, args=(provider,))
    else:
        st.markdown(f"**{name}에 보낼 내용**")
        st.text(preview["question"])
        for check in preview["address_checks"]:
            st.text(check)
        with st.expander(f"함께 보낼 {name} 대화 {len(preview['history'])}건과 답변 지침"):
            for turn in preview["history"]:
                st.text("질문 · " + turn["question"])
                st.text("답변 · " + turn["answer"])
            st.text(preview["system_instruction"])
            st.text("모델 · " + preview["model"])
            st.text("전송 위치 · " + preview["endpoint"])
        ready = credentials_ready and st.session_state.get(_CONFIRMED) is True
        if not ready:
            st.caption("전송하려면 위에서 인증 정보를 입력하고 무료 등급을 확인해 주세요.")
        st.button(f"{name}에 보내기", key="web_chat_cloud_send", type="primary", disabled=not ready,
                  on_click=_send_cloud, args=(provider,))
        st.button("질문 다시 쓰기", key="web_chat_cancel_preview", on_click=_cancel_preview, args=(provider,))
    if history:
        st.button("대화 지우기", key=provider.key("clear"), on_click=_clear,
                  args=(provider.key("history"), provider.key("draft")))


def render_web_chat():
    st.subheader("웹 보안 도우미")
    engine = st.radio("답변 방식", ("이 PC에서 답변", *_PROVIDERS), horizontal=True,
                      key="web_chat_engine", on_change=_switch_engine)
    if engine in _PROVIDERS:
        _cloud_chat(_PROVIDERS[engine])
    else:
        _local_chat()
    if st.session_state.get("web_chat_error"):
        st.warning(st.session_state.web_chat_error)
