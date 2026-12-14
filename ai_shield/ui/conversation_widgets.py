"""Shared controls for the two file inspection conversation views."""
import streamlit as st


def file_chat_header(title, new_key, on_new_chat):
    with st.container(key="conversation_header", horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
        st.subheader(title, anchor=False, width="content")
        st.button("새 대화", key=new_key, on_click=on_new_chat)


def suggested_question(identity, has_quote):
    questions = ["어떤 문장이 의심돼?" if has_quote else "어떤 부분을 검사했어?", "이 파일을 열어도 돼?"]
    with st.container(horizontal=True, key="conversation_questions"):
        for index, question in enumerate(questions):
            if st.button(question, key=f"chat_question_{identity}_{index}"):
                return question
    return None
