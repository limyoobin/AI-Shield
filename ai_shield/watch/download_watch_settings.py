"""Keep a local watch grant across app restarts. Scan results stay in memory."""
import json
import os
import tempfile
import threading
from pathlib import Path

from ai_shield.shared import BASE_DIR, load_policy
from ai_shield.watch.download_watch import get_download_watcher

SETTINGS_PATH = BASE_DIR / "config" / "download_watch.json"
MODES = ("static", "summary", "content")


def _settings(folder, mode, model, alerts_enabled):
    from ai_shield.chat.local_ai import _valid_model_name

    if not isinstance(folder, str) or mode not in MODES:
        raise ValueError("자동 검사에 사용할 폴더와 검사 방식을 확인하세요.")
    if mode != "static" and not _valid_model_name(model):
        raise ValueError("이 PC에 설치된 모델을 선택하세요.")
    if type(alerts_enabled) is not bool:
        raise ValueError("Windows 알림 설정을 확인하세요.")
    return {"folder": folder, "mode": mode, "model": None if mode == "static" else model,
            "alerts_enabled": alerts_enabled}


def _write(path, settings):
    # Readers either see the old complete grant or the new one.
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as f:
            json.dump(settings, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


class DownloadControl:
    def __init__(self, watcher, path):
        self.watcher = watcher
        self.path = path
        self._lock = threading.Lock()
        self._initialized = False
        self._options = None
        self.saved = False
        self.error = ""

    def _start(self, options, policy):
        from ai_shield.watch.download_ai import explain_scan, review_download_text

        model = options["model"]
        mode = options["mode"]
        self.watcher.start(options["folder"], policy, alerts_enabled=options["alerts_enabled"],
                           explain=(lambda summary: explain_scan(summary, model, enabled=True)["message"])
                           if mode == "summary" else None,
                           review_text=(lambda text: review_download_text(text, model, enabled=True, include_evidence=True))
                           if mode == "content" else None)

    def restore(self):
        with self._lock:
            if self._initialized:
                return
            self._initialized = True
            try:
                with self.path.open("rb") as source:
                    self.saved = True
                    raw = source.read(8193)
                if len(raw) > 8192:
                    raise ValueError
                stored = json.loads(raw.decode("utf-8-sig"))
                options = _settings(stored["folder"], stored["mode"], stored.get("model"),
                                    stored.get("alerts_enabled", os.name == "nt"))
                self._start(options, load_policy())
                self._options = options
            except FileNotFoundError:
                if self.saved:
                    self.error = "저장한 자동 검사 설정을 복원하지 못했습니다. 폴더를 확인하고 다시 시작하세요."
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                self.error = "저장한 자동 검사 설정을 복원하지 못했습니다. 폴더와 설정을 확인하고 다시 시작하세요."

    def start(self, folder, policy, mode, model, *, remember, alerts_enabled=None):
        options = _settings(folder, mode, model, os.name == "nt" if alerts_enabled is None else alerts_enabled)
        with self._lock:
            self._start(options, policy)
            try:
                if remember:
                    _write(self.path, options)
                else:
                    self.path.unlink(missing_ok=True)
            except OSError:
                self.watcher.stop()
                raise ValueError("자동 검사 설정을 저장하지 못했습니다. 앱 설정 폴더의 쓰기 권한을 확인하세요.") from None
            self.saved = remember
            self._options = options
            self.error = ""
            self._initialized = True

    def set_alerts_enabled(self, enabled):
        if type(enabled) is not bool:
            raise ValueError("Windows 알림 설정을 확인하세요.")
        with self._lock:
            if self._options is None or not self.watcher.snapshot()["running"]:
                raise ValueError("자동 검사 상태가 바뀌었습니다. 화면에서 다시 확인해 주세요.")
            updated = {**self._options, "alerts_enabled": enabled}
            if self.saved:
                try:
                    _write(self.path, updated)
                except OSError:
                    raise ValueError("Windows 알림 설정을 저장하지 못했습니다. 앱 설정 폴더의 쓰기 권한을 확인하세요.") from None
            self.watcher.set_alerts_enabled(enabled)
            self._options = updated

    @property
    def selected_model(self):
        with self._lock:
            return self._options["model"] if self._options else None

    def stop(self):
        with self._lock:
            self.watcher.stop()
            self._options = None
            self._initialized = True
            try:
                self.path.unlink(missing_ok=True)
            except OSError:
                self.error = "현재 감시는 중지했습니다. 앱 설정 폴더의 쓰기 권한을 확인한 뒤 자동 재개 설정을 해제하세요."
                return
            self.error = ""
            self.saved = False


download_control = DownloadControl(get_download_watcher(), SETTINGS_PATH)
