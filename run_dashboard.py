"""Run the local web UI and its download watcher in the same process."""
import argparse
import os
import sys
from pathlib import Path

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8501)
    args = parser.parse_args()
    os.environ["STREAMLIT_BROWSER_GATHER_USAGE_STATS"] = "false"
    from streamlit.web import cli
    from ai_shield.watch.download_watch_settings import download_control
    from ai_shield.ui.web_protection import firefox_control

    download_control.restore()
    firefox_control.restore()
    sys.argv = ["streamlit", "run", str(Path(__file__).resolve().with_name("dashboard.py")),
                "--browser.gatherUsageStats=false", "--server.address=127.0.0.1", f"--server.port={args.port}",
                "--server.headless=true", "--server.fileWatcherType=none"]
    raise SystemExit(cli.main())
