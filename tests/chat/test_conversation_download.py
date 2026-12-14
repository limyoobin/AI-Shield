from pathlib import Path
from types import SimpleNamespace

from streamlit.testing.v1 import AppTest

from ai_shield.chat import conversation_download as chat
from ai_shield.chat import conversation_model
from ai_shield.watch.download_watch import _row


def test_new_chat_clears_the_notification_link_and_opens_chat_composer(monkeypatch):
    from ai_shield.ui import download_watch_ui
    monkeypatch.setattr(download_watch_ui, "is_local_session", lambda: True)
    monkeypatch.setattr(chat, "is_local_session", lambda: True)
    monkeypatch.setattr(chat, "_find", lambda review_id: None)
    app = AppTest.from_file(str(Path(__file__).resolve().parents[2] / "dashboard.py"))
    app.query_params.update(view="chat", download="c" * 32)
    app.run()
    assert not app.exception and any("지워졌습니다" in msg.value for msg in app.info)
    app.button(key="download_chat_new").click().run()
    assert "download" not in app.query_params
    assert app.chat_input[0].key == "conversation_composer"
    assert app.query_params["view"] == "chat"


def test_download_turns_match_live_inspection_even_during_a_background_update(monkeypatch):
    row = _row("검증.txt", "REVIEW", "")
    row["evidence"] = [{"kind": "credentials", "quote": "인증번호를 제출하세요."}]
    rows = [row]
    monkeypatch.setattr(chat, "is_local_session", lambda: True)
    monkeypatch.setattr(chat, "get_download_watcher", lambda: SimpleNamespace(snapshot=lambda: {"results": rows}))
    calls = []
    def answer(question, history, *, preferred_model, evidence):
        calls.append((question, len(history), evidence["review_id"]))
        if len(calls) == 2:
            row["ai_context"]["state"] = "complete"
        return {"ok": True, "answer": "선택한 검사의 인증정보 요구를 확인하세요.", "model": "fixture", "notice": ""}
    monkeypatch.setattr(conversation_model, "answer_chat", answer)
    app = AppTest.from_string("from ai_shield.chat.conversation_download import render_attached_download\n"
                              "render_attached_download(on_new_chat=lambda: None)")
    app.session_state["conversation_download_id"] = row["review_id"]
    app.run()
    assert not app.exception and not calls
    for q in ("왜 의심되나요?", "그럼 다음 단계는요?"):
        app.chat_input[0].set_value(q).run()
    assert [n for _, n, _ in calls] == [0, 1]
    assert "conversation_download_turns" not in app.session_state
    assert app.session_state["conversation_download_pending"]["question"] == "그럼 다음 단계는요?"
    app.button(key="download_chat_retry").click().run()
    assert len(calls) == 3 and calls[-1][1] == 0
    assert len(app.session_state["conversation_download_turns"]) == 1
    rows.clear()
    app.run()
    assert not app.chat_input and "conversation_download_turns" not in app.session_state


def test_opening_permission_is_attributed_to_the_scan_and_cites_the_verdict(monkeypatch):
    from ai_shield.chat import local_ai
    from ai_shield.watch.download_advisor import file_opening_guidance
    row = _row("연습.txt", "REVIEW", "")
    monkeypatch.setattr(chat, "is_local_session", lambda: True)
    monkeypatch.setattr(chat, "_find", lambda review_id: row)
    monkeypatch.setattr(local_ai, "_client", lambda: (_ for _ in ()).throw(AssertionError("unexpected connection")))
    app = AppTest.from_string("from ai_shield.chat.conversation_download import render_attached_download\n"
                              "render_attached_download(on_new_chat=lambda: None)")
    app.session_state["conversation_download_id"] = row["review_id"]
    app.run()
    app.button(key=f"chat_question_{row['review_id']}_1").click().run()
    assert not app.exception
    captions = [item.value for item in app.caption]
    assert "검사 판정 안내" in captions and "로컬 AI 답변" not in captions
    assert app.session_state["conversation_download_turns"][0]["answer"] == file_opening_guidance("REVIEW") + "\n\n검사 근거 · E00"
