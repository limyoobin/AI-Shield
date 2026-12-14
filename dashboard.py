"""Document-first application entry; specialist research tools remain available."""
from __future__ import annotations
import os
import re
import runpy
os.environ.setdefault("STREAMLIT_BROWSER_GATHER_USAGE_STATS", "false")
import streamlit as st
from ai_shield.shared import load_policy
from ai_shield.ui.document_ui import CSS, BRAND_MARKUP, shell_css, theme_css
from ai_shield.ui.dashboard_state import retain_expert_inputs

if "app_surface" not in st.session_state:
    view = st.query_params.get("view")
    st.session_state.app_surface = {"advanced": "전문 도구", "chat": "AI 대화"}.get(view, "문서 검사")
    if view == "chat" and re.fullmatch(r"[a-f0-9]{32}", st.query_params.get("download", "")):
        st.session_state.conversation_download_id = st.query_params["download"]
    if view == "downloads":
        st.session_state.doc_input_mode = "다운로드 자동 검사"
    elif st.query_params.get("view") == "upload":
        st.session_state.doc_input_mode = "파일 업로드"
    elif st.query_params.get("view") == "web":
        st.session_state.doc_input_mode = "웹 보호"
page_name = st.session_state.app_surface
if (page_name == "문서 검사" and st.session_state.get("doc_stage", 1) == 1
        and st.session_state.get("doc_input_mode") in {"웹 보호", "다운로드 자동 검사"}):
    page_name = st.session_state.doc_input_mode
st.set_page_config(page_title=f"AI Shield · {page_name}", page_icon="◈", layout="wide", initial_sidebar_state="expanded")
if "ui_theme" not in st.session_state:
    st.session_state.ui_theme = "light"
if "colorblind_mode" not in st.session_state:
    st.session_state.colorblind_mode = False
# Canonical preferences survive page/stage widget cleanup. Both controls are
# rendered before either surface, so switching never removes the active widget.
st.session_state._surface_choice = st.session_state.app_surface
st.session_state._theme_choice = st.session_state.ui_theme == "dark"
st.session_state._colorblind_choice = st.session_state.colorblind_mode
retain_expert_inputs(st.session_state)
# Keep the current document tab and unsent text when Streamlit unmounts their widgets.
for key in ("doc_input_mode", "doc_text"):
    if key in st.session_state:
        st.session_state[key] = st.session_state[key]

def change_surface():
    if st.session_state.app_surface == "문서 검사" and st.session_state._surface_choice == "AI 대화":
        from ai_shield.chat.conversation_report import open_visible_report
        open_visible_report()
    st.session_state.app_surface = st.session_state._surface_choice

def change_theme():
    st.session_state.ui_theme = "dark" if st.session_state._theme_choice else "light"

def change_colorblind():
    st.session_state.colorblind_mode = st.session_state._colorblind_choice

st.markdown(shell_css(), unsafe_allow_html=True)
with st.container(key="app_shell_header"):
    brand, navigation, appearance = st.columns([2.6, 2.1, 1])
    with brand:
        st.markdown(BRAND_MARKUP, unsafe_allow_html=True)
    with navigation:
        st.radio("화면", ["문서 검사", "AI 대화", "전문 도구"], horizontal=True,
                 label_visibility="collapsed", key="_surface_choice", on_change=change_surface)
    with appearance, st.container(horizontal=True, key="appearance_modes"):
        st.toggle("다크 모드", key="_theme_choice", on_change=change_theme)
        st.toggle("색맹 모드", key="_colorblind_choice", on_change=change_colorblind)

params = st.query_params.to_dict()
route = {key: value for key, value in params.items() if key not in {"view", "warning", "download"}}
if st.session_state.app_surface == "AI 대화":
    route["view"] = "chat"
    download_id = st.session_state.get("conversation_download_id")
    if isinstance(download_id, str) and re.fullmatch(r"[a-f0-9]{32}", download_id):
        route["download"] = download_id
elif st.session_state.app_surface == "전문 도구":
    route["view"] = "advanced"
else:
    doc_view = {"파일 업로드": "upload", "다운로드 자동 검사": "downloads", "웹 보호": "web"}
    view = doc_view.get(st.session_state.get("doc_input_mode"))
    if view:
        route["view"] = view
    if view == "web" and params.get("view") == "web" and params.get("warning") in {"brand", "http", "authority"}:
        route["warning"] = params["warning"]
if route != params:
    st.query_params.from_dict(route)

if st.session_state.app_surface == "문서 검사":
    st.markdown(CSS, unsafe_allow_html=True)
    from ai_shield.ui.document_app import render_document_app
    render_document_app(load_policy())
elif st.session_state.app_surface == "AI 대화":
    from ai_shield.ui.conversation_ui import render_conversation
    render_conversation()
else:
    runpy.run_module("ai_shield.ui.expert.advanced_dashboard", run_name="__main__")

st.markdown(theme_css(st.session_state.ui_theme, colorblind=st.session_state.colorblind_mode), unsafe_allow_html=True)
