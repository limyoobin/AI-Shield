"""Start the Windows installation beside its private runtime and model directory."""
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser


APP = Path(__file__).resolve().parent
ROOT = APP.parent
URL = "http://127.0.0.1:8502"
LOCAL_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def ready(url):
    try:
        with LOCAL_HTTP.open(url, timeout=1) as response:
            return response.status == 200
    except (OSError, urllib.error.URLError):
        return False


def launch(*, background_only=False):
    if background_only and not any((APP / "config" / name).is_file()
                                   for name in ("download_watch.json", "firefox_web_alerts.enabled")):
        return
    env = os.environ.copy()
    env.update(OLLAMA_HOST="127.0.0.1:11434", OLLAMA_MODELS=str(ROOT / "Models"),
               OLLAMA_NO_CLOUD="1", STREAMLIT_BROWSER_GATHER_USAGE_STATS="false",
               PYTHONNOUSERSITE="1", PYTHONUTF8="1")
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    background = dict(cwd=APP, env=env, creationflags=subprocess.CREATE_NO_WINDOW,
                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ollama = ROOT / "Ollama" / "ollama.exe"
    if ollama.exists() and not ready("http://127.0.0.1:11434/api/version"):
        subprocess.Popen([str(ollama), "serve"], **background)
    if not ready(URL + "/_stcore/health"):
        proc = subprocess.Popen([str(ROOT / "Python" / "python.exe"), str(APP / "run_dashboard.py"),
                                 "--port", "8502"], **background)
        for _ in range(45):
            if ready(URL + "/_stcore/health"):
                break
            if proc.poll() is not None:
                break
            time.sleep(0.4)
    if background_only:
        return
    if ready(URL + "/_stcore/health"):
        webbrowser.open(URL + "/?view=chat")
    else:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, "AI Shield를 시작할 수 없습니다. 로컬 포트 8502와 설치 폴더를 확인하세요.",
                                         "AI Shield", 0x10)


if __name__ == "__main__":
    launch(background_only="--background" in sys.argv[1:])
