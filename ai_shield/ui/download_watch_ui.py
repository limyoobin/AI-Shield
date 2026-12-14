"""Local download inspection controls for the document workspace."""
import os
from pathlib import Path
from urllib.parse import urlsplit

import streamlit as st

from ai_shield.chat.local_ai import list_local_models
from ai_shield.watch.download_ai import CONTEXT_LABELS
from ai_shield.watch.download_watch import get_download_watcher
from ai_shield.watch.download_watch_settings import download_control

STATIC = "기본 검사"
SUMMARY = "기본 검사 + AI 결과 설명"
CONTENT = "기본 검사 + AI 본문 검토"
VERDICTS = {"ALLOW": "검사 범위 내 미탐지", "SANITIZE": "정제본 재검사 통과", "REVIEW": "추가 확인 필요",
            "BLOCK": "전달 차단 기준 해당", "ERROR": "검사 미완료"}
CONTEXT_STATES = {"queued": "대기 중", "running": "검사 중", "skipped": "확인할 본문 없음", "not_run": "검사 미실행", "disabled": "미선택", "incomplete": "검사 미완료",
                  "insufficient": "비교할 문맥 부족", "complete": "후보 없음"}
ALERT_STATUS = {
    "queued": "Windows 알림 전송 대기 중",
    "accepted": "Windows가 알림을 접수했습니다.",
    "disabled_by_user": "Windows 알림이 꺼져 있습니다. 시스템 알림 설정을 확인해 주세요.",
    "disabled_for_app": "Windows 알림 설정에서 AI Shield 알림을 허용해 주세요.",
    "disabled_by_policy": "Windows 정책에 따라 알림이 제한되어 있습니다.",
    "unavailable": "이 PC에서 Windows 알림을 사용할 수 없습니다.",
    "failed": "Windows에 알림을 전달하지 못했습니다.",
    "skipped": "이번 알림은 생략됐습니다.",
}


def _change_alert_setting():
    try:
        download_control.set_alerts_enabled(st.session_state.watch_live_alerts)
    except ValueError as exc:
        st.session_state.watch_alert_error = str(exc)


def _alert_controls(state):
    if os.name != "nt":
        return False
    label = "의심 파일 Windows 알림"
    if state["running"]:
        # Read back the shared setting on each full rerun, including changes
        # from other tabs. Only an explicit widget click changes the setting.
        st.session_state.watch_live_alerts = state["alerts_enabled"]
        enabled = st.toggle(label, key="watch_live_alerts", on_change=_change_alert_setting)
    else:
        enabled = st.toggle(label, value=True, key="watch_start_alerts")
    error = st.session_state.pop("watch_alert_error", None)
    if error:
        st.warning(error)
    st.caption("의심 구절은 민감정보를 가린 뒤 최대 두 개까지 알립니다. 화면 글자를 읽지 못했거나 Word 숨김 서식만 발견한 경우에는 검토 알림을 보냅니다. 잠금 화면 표시는 Windows 설정을 따릅니다.")
    if st.button("시험 알림 보내기", key="watch_test_alert", disabled=not enabled):
        from ai_shield.watch.windows_alerts import send_download_alert
        status = send_download_alert("test")
        if status == "accepted":
            st.success("Windows가 시험 알림을 접수했습니다. 알림 센터에서 AI Shield를 확인하세요.")
        else:
            st.warning(ALERT_STATUS.get(status, ALERT_STATUS["failed"]))
    return enabled


def _context_line(result):
    counts = result["categories"]
    labels = [f"{label} {counts[k]}건" for k, label in CONTEXT_LABELS.items() if counts.get(k)]
    if labels and result["state"] != "complete":
        labels.append(CONTEXT_STATES[result["state"]])
    return " · ".join(labels) if labels else CONTEXT_STATES[result["state"]]


def _row_title(row):
    if row["verdict"] in {"BLOCK", "REVIEW", "ERROR"}:
        return VERDICTS[row["verdict"]]
    if row["context"]["categories"] or row["ai_context"]["categories"]:
        return "본문에 확인할 문장이 있습니다"
    if row["finding_count"]:
        return "파일 보안 탐지 항목이 있습니다"
    if row["ai_context"]["state"] in {"queued", "running"}:
        return "기본 검사 완료 · 로컬 AI 검토 중"
    if row.get("visual", {}).get("complete") and row["context"]["state"] == "skipped":
        if row["visual"].get("lines") == 0 and row["visual"].get("qr") == 0:
            return "화면에서 인식한 글자와 QR이 없습니다"
        return "이미지 글자·QR 검사 완료"
    if "incomplete" in {row["context"]["state"], row["ai_context"]["state"]}:
        return "본문 문맥 검사 미완료"
    if row["context"]["state"] != "complete" and row["ai_context"]["state"] != "complete":
        return "파일 검사 완료 · 본문 문맥 확인 범위 제한"
    return "검사 완료 · 확인된 후보 없음"


def _downloads_path():
    if os.name == "nt":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as key:
                value, _ = winreg.QueryValueEx(key, "{374DE290-123F-4565-9164-39C4925E467B}")
            return os.path.expandvars(value)
        except OSError:
            pass
    return str(Path.home() / "Downloads")


_QUESTIONS = {
    "why": "왜 이런 결과가 나왔나요?",
    "next": "지금 무엇을 하면 되나요?",
    "coverage": "어디까지 검사했나요?",
}


def _advisor(state, review_id):
    from ai_shield.watch.download_advisor import advise_download

    if st.button("← 최근 검사로", key="watch_advisor_back"):
        st.session_state.pop("watch_advisor_file", None)
        st.session_state.pop("watch_advisor_answer", None)
        st.rerun()
    row = next((r for r in state["results"] if r.get("review_id") == review_id), None)
    if row is None:
        st.session_state.pop("watch_advisor_answer", None)
        st.info("이 파일의 검사 결과가 최근 목록에서 지워졌습니다.")
        return
    st.subheader("로컬 보안 도우미")
    st.text(row["filename"])
    st.write(_row_title(row))
    for item in row.get("evidence", []):
        st.text("“" + item["quote"] + "”")
        st.caption(item["label"])
    st.caption("이 PC의 모델에는 판정, 탐지 유형, 검사 범위만 전달합니다. 파일명과 인용 구절은 이 화면에서 확인할 수 있습니다.")
    model = download_control.selected_model
    if not model:
        if st.button("이 PC에 설치된 모델 확인", key="watch_advisor_discover"):
            st.session_state.watch_advisor_catalog = list_local_models(enabled=True)
        catalog = st.session_state.get("watch_advisor_catalog", {})
        models = [entry["name"] for entry in catalog.get("models", [])]
        if models:
            model = st.selectbox("사용할 로컬 모델", models, key="watch_advisor_model")
        elif catalog:
            st.caption(catalog["message"])
    if model:
        st.caption("로컬 모델 · " + model)
    intent = st.radio("질문", list(_QUESTIONS), format_func=_QUESTIONS.get,
                      key="watch_advisor_intent", horizontal=True)
    context = row["ai_context"]
    identity = (review_id, intent, model, context["state"], tuple(sorted(context["categories"].items())))
    if st.button("이 PC의 AI에게 묻기" if model else "기본 안내 보기",
                 key="watch_advisor_ask", type="primary"):
        with st.spinner("검사 근거를 확인하고 있어요…"):
            answer = advise_download(row, intent, model, enabled=bool(model))
        st.session_state.watch_advisor_answer = (identity, answer)
    stored = st.session_state.get("watch_advisor_answer")
    if stored and stored[0] == identity:
        answer = stored[1]
        st.caption("로컬 AI 답변" if answer["engine"] == "local-llm" else "기본 보안 안내")
        st.text(answer["message"])
        if answer["notice"]:
            st.caption(answer["notice"])


def _results(was_running, was_stopping):
    state = get_download_watcher().snapshot()
    if (state["running"], state["stopping"]) != (was_running, was_stopping):
        st.rerun()
    if state["error"]:
        st.warning(state["error"])
    active = state.get("active_filename") if state["running"] else None
    if active:
        st.caption("검사 중")
        st.text(active)
    if not state["results"]:
        if state["running"] and not active:
            st.caption("새 파일의 다운로드가 끝나면 검사 결과가 표시됩니다. 각 결과에서 로컬 보안 도우미에게 이유와 대처 방법을 물어볼 수 있습니다.")
        return
    st.markdown("**최근 검사**")
    for row in state["results"]:
        with st.container(border=True):
            st.text(row["filename"])
            st.write(_row_title(row))
            for item in row.get("evidence", []):
                st.text("“" + item["quote"] + "”")
                st.caption(item["label"])
            st.caption(f'{row["time"][11:19]} · 파일 보안 검사 {VERDICTS[row["verdict"]]} · 탐지 {row["finding_count"]}건')
            if row.get("signature_label"):
                description = "확장자와 불일치" if row.get("signature_mismatch") else "헤더에서 식별"
                st.caption(f'파일 시그니처 · {row["signature_label"]} · {description}')
            st.text("기본 문맥 검사 · " + _context_line(row["context"]))
            st.text("로컬 AI 본문 검토 · " + _context_line(row["ai_context"]))
            if "visual" in row:
                visual = row["visual"]
                if visual["complete"]:
                    st.text(f'이미지 글자·QR 검사 · 인식한 글자 {visual["lines"]}줄 · QR {visual["qr"]}개')
                else:
                    st.text("이미지 글자·QR 검사 · 미완료")
            if row["verdict"] in {"BLOCK", "REVIEW", "ERROR"}:
                st.text(row["reason"])
            if row["rule_ids"]:
                st.caption("판정 근거  " + ", ".join(row["rule_ids"]))
            if row["ai_note"]:
                st.text(row["ai_note"])
            if row.get("alert_status") in ALERT_STATUS:
                st.caption(ALERT_STATUS[row["alert_status"]])
            if row.get("review_id") and st.button("이 파일로 AI 대화", key="watch_chat_" + row["review_id"], type="primary"):
                from ai_shield.chat.conversation_download import select_download
                select_download(row["review_id"])
                st.rerun()
            if row.get("review_id") and st.button("간단 안내 보기", key="watch_help_" + row["review_id"]):
                st.session_state.watch_advisor_file = row["review_id"]
                st.session_state.pop("watch_advisor_answer", None)
                st.rerun()


def is_local_session():
    loopback = {"localhost", "127.0.0.1", "::1"}
    return (st.get_option("server.address") in loopback
            and urlsplit(st.context.url).hostname in loopback
            and st.context.ip_address in {None, *loopback, "::ffff:127.0.0.1"})


def render_download_watch(policy):
    st.subheader("다운로드 자동 검사")
    if not is_local_session():
        st.info("자동 검사는 이 PC에서 로컬 주소로 앱을 실행한 뒤 사용할 수 있어요.")
        return
    watcher = get_download_watcher()
    download_control.restore()
    state = watcher.snapshot()
    st.caption("선택한 폴더에 다운로드된 파일을 이 PC에서 검사합니다. 탭을 닫아도 앱이 실행 중이면 검사가 계속됩니다.")
    if download_control.error:
        st.warning(download_control.error)
    if state["running"]:
        st.success("자동 검사 중")
        st.text(state["folder"])
        st.caption("앱을 다시 실행하면 감시를 재개합니다." if download_control.saved else "이번 앱 실행 동안 검사합니다.")
        _alert_controls(state)
        if st.button("자동 검사 끄기", key="watch_stop"):
            download_control.stop()
            st.rerun()
    elif state["stopping"]:
        st.info("진행 중인 검사를 종료하고 있습니다.")
    else:
        if download_control.saved and st.button("저장된 자동 재개 설정 해제", key="watch_forget"):
            download_control.stop()
            st.rerun()
        folder = st.text_input("검사할 폴더", value=_downloads_path(), key="watch_folder")
        mode = st.selectbox("검사 방식", [STATIC, SUMMARY, CONTENT], key="watch_mode")
        model = None
        if mode != STATIC:
            st.caption("AI 결과 설명에는 판정과 분류별 건수만 사용합니다." if mode == SUMMARY else
                       "AI 본문 검토를 선택하면 재검사를 통과한 텍스트에서 규칙으로 찾은 민감정보를 가린 뒤, 이 PC의 모델에서 최대 8,000자, 본문 구간 80개까지 검토합니다.")
            if st.button("설치된 모델 확인", key="watch_discover"):
                st.session_state.watch_catalog = list_local_models(enabled=True)
            catalog = st.session_state.get("watch_catalog", {})
            models = [entry["name"] for entry in catalog.get("models", [])]
            if models:
                model = st.selectbox("이 PC의 모델", models, key="watch_model")
            elif catalog:
                st.info(catalog["message"])
        alerts = _alert_controls(state)
        remember = st.checkbox("앱을 다시 실행해도 이 폴더 계속 검사", value=True, key="watch_remember",
                               help="폴더 경로, 검사 방식, 모델 이름과 알림 선택을 이 PC에 저장합니다. 자동 검사를 끄면 이 설정도 지웁니다.")
        st.caption("시작 버튼을 누르면 이 폴더를 읽도록 허용합니다. 앱은 최근 검사 결과 30건을 메모리에 보관합니다.")
        if st.button("이 폴더 자동 검사 시작", type="primary", key="watch_start",
                     disabled=mode != STATIC and not model):
            try:
                mode_id = {STATIC: "static", SUMMARY: "summary", CONTENT: "content"}[mode]
                download_control.start(folder, policy, mode_id, model, remember=remember, alerts_enabled=alerts)
            except ValueError as exc:
                st.warning(str(exc))
            else:
                st.rerun()
    if st.session_state.get("watch_advisor_file"):
        _advisor(state, st.session_state.watch_advisor_file)
    else:
        st.fragment(run_every="2s" if state["running"] or state["stopping"] else None)(_results)(state["running"], state["stopping"])
    with st.expander("자동 검사 범위"):
        st.write("감시를 시작한 뒤 이 폴더에 새로 저장되거나 교체되는 파일을 확인합니다. 진행 중인 다운로드와 하위 폴더, 파일시스템 링크는 건너뜁니다.")
        st.write("5 MiB 이하의 HWP·HWPX·DOCX·PDF·TXT·HTML·PNG·JPEG·단일 프레임 WebP를 검사합니다. 구형 Word(DOC), 매크로 형식(DOCM), 암호가 걸린 Word 문서는 본문 검사를 보류합니다.")
        st.write("5 MiB를 넘는 파일은 처음 4 KiB까지의 시그니처와 확장자를 대조합니다. 본문·이미지·AI 검사는 크기 제한으로 보류합니다.")
        st.write("파일 열기와 다운로드 자체는 Windows가 관리합니다. 판정 근거를 더 자세히 보려면 ‘파일 업로드’에서 문서를 선택하세요.")
        st.write("앱 안의 최근 결과와 발췌 구절은 메모리에 보관하고 앱을 종료하면 지웁니다. Windows 알림 센터의 알림은 최대 12시간 동안 남을 수 있습니다.")
