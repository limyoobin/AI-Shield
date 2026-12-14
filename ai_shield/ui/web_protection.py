"""Local opt-in and settings panel for Firefox navigation alerts."""
import os
import threading
from urllib.parse import urlsplit

from ai_shield.shared import BASE_DIR
from ai_shield.web.firefox_watch import get_firefox_watcher


class FirefoxControl:
    def __init__(self, watcher, marker):
        self.watcher = watcher
        self.marker = marker
        self._lock = threading.Lock()
        self._restored = False

    def restore(self):
        with self._lock:
            if not self._restored and self.marker.is_file():
                self.watcher.start()
            self._restored = True

    def set_enabled(self, enabled):
        with self._lock:
            if enabled:
                self.marker.parent.mkdir(parents=True, exist_ok=True)
                self.marker.touch()
                try:
                    self.watcher.start()
                except Exception:
                    self.marker.unlink(missing_ok=True)
                    raise
            else:
                self.marker.unlink(missing_ok=True)
                self.watcher.stop()
            self._restored = True


firefox_control = FirefoxControl(get_firefox_watcher(), BASE_DIR / "config" / "firefox_web_alerts.enabled")

_STATES = {
    "stopped": "웹 경고 꺼짐",
    "starting": "Firefox 연결 중",
    "waiting_profile": "기본 Firefox 프로필을 기다리는 중입니다.",
    "waiting_db": "Firefox 방문 기록을 사용할 수 있을 때 검사를 시작합니다.",
    "watching": "Firefox의 새 방문을 검사하고 있습니다.",
    "retrying": "Firefox 기록에 일시적으로 접근할 수 없어 연결을 재시도합니다.",
}


def _show_status():
    import streamlit as st

    from ai_shield.ui.download_watch_ui import ALERT_STATUS
    state = firefox_control.watcher.snapshot()
    st.write(_STATES.get(state["state"], "Firefox 연결 상태를 확인하는 중입니다."))
    if state["running"]:
        st.caption(f'이번 실행에서 검사한 방문 {state["checked"]}건 · Windows가 접수한 경고 {state["alerts"]}건')
        status = state.get("last_alert_status")
        if status and status != "accepted":
            st.caption(ALERT_STATUS.get(status, "Windows 알림 전달 상태를 확인해 주세요."))


def render_web_protection():
    import streamlit as st
    st.subheader("웹 보호")
    if st.button("파일 AI 대화 열기", icon=":material/forum:", key="web_open_file_chat"):
        st.session_state.app_surface = "AI 대화"
        st.rerun()
    loopback = {"localhost", "127.0.0.1", "::1"}
    if (os.name != "nt" or st.get_option("server.address") not in loopback
            or urlsplit(st.context.url).hostname not in loopback
            or st.context.ip_address not in {None, *loopback, "::ffff:127.0.0.1"}):
        st.info("Windows 설치본을 이 PC의 로컬 주소에서 열어 웹 경고를 설정하세요.")
        return
    firefox_control.restore()
    st.markdown("**Firefox 방문 경고**")
    st.write("공개 사이트에 HTTP로 접속하거나 네이버·은행 사칭 징후가 있는 주소를 방문하면 Windows 알림으로 이유를 알려줍니다.")
    st.caption("Firefox의 기본 프로필에 새 일반 방문이 기록된 뒤 연결 방식과 호스트를 검사합니다. 전체 주소·검색어·페이지 내용은 가져오지 않습니다. 비공개 창과 방문 기록이 꺼진 창은 검사할 수 없습니다.")
    running = firefox_control.watcher.snapshot()["running"]
    if st.button("Firefox 경고 끄기" if running else "Firefox 경고 켜기", key="web_firefox_toggle"):
        try:
            firefox_control.set_enabled(not running)
        except OSError:
            st.error("웹 보호 설정을 변경할 수 없습니다. 설치 폴더의 쓰기 권한을 확인해 주세요.")
        else:
            st.rerun()
    st.fragment(run_every="3s" if running else None)(_show_status)()
    from ai_shield.ui.web_chat_ui import render_web_chat
    render_web_chat()
    with st.expander("Edge·Chrome에서 페이지 경고 사용하기"):
        st.write("확장 관리 화면에서 개발자 모드를 켜고 ‘압축 풀린 확장 프로그램 로드’로 아래 폴더를 선택하세요. 이미 설치했다면 확장을 새로고침하세요.")
        st.code(str(BASE_DIR / "extension"), language=None)
        st.write("AI Shield 확장 옵션에서 방문 경고를 켜고 사이트 접근 권한을 허용하세요. 다운로드 검사와 별도로 동작합니다.")
    st.caption("HTTP 경고는 연결이 암호화되지 않았다는 뜻입니다. 이름을 알아보기 어려운 피싱 주소나 정상 사이트 자체가 침해된 경우에는 경고가 없을 수 있습니다.")
