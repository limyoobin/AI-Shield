"""Opt-in Windows alerts for new visits recorded in the default Firefox profile."""
import configparser
import hashlib
import os
import queue
import sqlite3
import stat
import threading
import time
from contextlib import closing
from pathlib import Path, PurePosixPath
from typing import NamedTuple

_BATCH = 64
_FRESH_SECONDS = 45
_DEDUPE_SECONDS = 90
_UPGRADE_SECONDS = 2.0
_NONLOCAL = 0x400 | 0x1000 | 0x40000 | 0x400000

# Firefox stores these origins separately. Never select full URLs, search
# terms, referrer URLs or titles. For redirects, retain the numeric
# predecessor only to correlate source and destination within a short window.
_ORIGINS = """
    WITH recent AS (
        SELECT id, place_id, visit_type, visit_date,
               CASE WHEN visit_type IN (5,6) THEN from_visit ELSE NULL END AS redirected_from
        FROM moz_historyvisits
        WHERE id > ? AND id <= ? ORDER BY id DESC LIMIT ?
    )
    SELECT v.id, v.redirected_from, o.prefix, o.host FROM recent v JOIN moz_places p ON p.id=v.place_id
    JOIN moz_origins o ON o.id=p.origin_id
    WHERE v.visit_type IN (1,2,3,5,6,9) AND v.visit_date BETWEEN ? AND ?
    AND o.prefix IN ('http://','https://') AND length(o.host) BETWEEN 1 AND 300
    ORDER BY v.id
"""


class _Visit(NamedTuple):
    id: int
    redirected_from: int | None
    origin: str


class _OfficialUpgrades:
    def __init__(self):
        self.pending = {}

    def settled(self, visits, now):
        from ai_shield.web.navigation_policy import official_redirect_brand
        origins = []
        for visit in visits:
            if not visit.origin.startswith("http://") and not self.pending:
                origins.append(visit.origin)
                continue
            brand = official_redirect_brand(visit.origin)
            earlier = self.pending.get(visit.redirected_from)
            if earlier and brand == earlier[0] and now <= earlier[2]:
                # Only Places' explicit redirect link may cancel the earlier
                # visit. Separate tabs and ordinary links keep their own alerts.
                del self.pending[visit.redirected_from]
            if brand and visit.origin.startswith("http://"):
                if len(self.pending) >= 2 * _BATCH:
                    oldest = next(iter(self.pending))
                    origins.append(self.pending.pop(oldest)[1])
                self.pending[visit.id] = (brand, visit.origin, now + _UPGRADE_SECONDS)
            else:
                origins.append(visit.origin)
        for visit_id, (_, origin, deadline) in list(self.pending.items()):
            if now >= deadline:
                del self.pending[visit_id]
                if now - deadline <= _FRESH_SECONDS:
                    origins.append(origin)
        return origins


def _local_directory(path):
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("invalid local path")
    if os.name == "nt":
        import ctypes
        if (len(path.drive) != 2 or not path.drive[0].isalpha() or path.drive[1] != ":"
                or ctypes.windll.kernel32.GetDriveTypeW(path.anchor) != 3):
            raise ValueError("not a local fixed drive")
    for part in (*reversed(path.parents), path):
        st = part.lstat()
        if not stat.S_ISDIR(st.st_mode) or getattr(st, "st_file_attributes", 0) & _NONLOCAL:
            raise ValueError("not a local directory")
    return path


def _file_stat(path):
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
            or getattr(st, "st_file_attributes", 0) & _NONLOCAL):
        raise ValueError("not a local regular file")
    return st


def _ini(path):
    cfg = configparser.ConfigParser(interpolation=None)
    try:
        _file_stat(path)
    except FileNotFoundError:
        return cfg
    with path.open("rb") as stream:
        raw = stream.read(131073)
    if len(raw) > 131072:
        raise ValueError("profile configuration too large")
    cfg.read_string(raw.decode("utf-8-sig"))
    return cfg


def default_profile(root=None):
    """Resolve a unique declared Firefox default below the standard Profiles directory."""
    if root is None:
        if os.name != "nt":
            return None
        root = Path.home() / "AppData/Roaming/Mozilla/Firefox"
    root = _local_directory(root)
    cfg = _ini(root / "profiles.ini")
    declared = {cfg[s].get("Path", "") for s in cfg.sections()
                if s.startswith("Profile") and cfg[s].get("IsRelative", "") == "1"}
    defaults = {cfg[s]["Default"] for s in cfg.sections() if s.startswith("Install") and "Default" in cfg[s]}
    # Current Firefox writes the selected install profile to profiles.ini.
    # Only consult the companion file if the primary lacks that declaration.
    if not defaults:
        installs = _ini(root / "installs.ini")
        defaults.update(installs[s]["Default"] for s in installs.sections() if "Default" in installs[s])
    if not defaults:
        defaults = {cfg[s].get("Path", "") for s in cfg.sections()
                    if s.startswith("Profile") and cfg[s].get("Default") == "1"}
    if len(defaults) != 1:
        return None
    selected = defaults.pop()
    parts = PurePosixPath(selected.replace("\\", "/")).parts
    if (selected not in declared or len(parts) != 2 or parts[0].casefold() != "profiles"
            or parts[1] in {".", ".."} or ":" in parts[1] or Path(parts[1]).is_reserved()):
        return None
    return _local_directory(root.joinpath(*parts))


def _identity(path):
    _local_directory(path.parent)
    st = _file_stat(path)
    for suffix in ("-journal", "-wal", "-shm"):
        try:
            _file_stat(path.with_name(path.name + suffix))
        except FileNotFoundError:
            pass
    return (path, st.st_dev, st.st_ino)


def _poll(path, previous, cursor, started_us):
    identity = _identity(path)
    uri = path.as_uri() + "?mode=ro&cache=private"
    wal = path.with_name(path.name + "-wal")
    if not wal.exists() and not path.with_name(path.name + "-journal").exists():
        # A closed WAL database has no live sidecars. SQLite's normal WAL reader
        # may create a new -shm even with mode=ro. Read its checkpoint instead.
        uri += "&immutable=1"
    elif wal.exists() and not path.with_name(path.name + "-shm").exists():
        raise sqlite3.OperationalError("history WAL index not ready")
    with closing(sqlite3.connect(uri, uri=True, timeout=0.15)) as connection:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("BEGIN")
        latest = connection.execute("SELECT COALESCE(MAX(id), 0) FROM moz_historyvisits").fetchone()[0]
        if previous != identity or latest <= cursor:
            return identity, latest, []
        now = time.time_ns() // 1000
        lower = max(started_us, now - _FRESH_SECONDS * 1_000_000)
        rows = connection.execute(_ORIGINS, (cursor, latest, _BATCH, lower, now)).fetchall()
    if _identity(path) != identity:
        raise OSError("profile database changed")
    visits = [_Visit(visit_id, source_id, scheme + host) for visit_id, source_id, scheme, host in rows
               if isinstance(host, str) and not any(ch in host for ch in "/?#\\@")
               and not any(ord(ch) <= 32 or ord(ch) == 127 for ch in host)]
    return identity, latest, visits


def _classify(origin):
    from ai_shield.web.navigation_policy import classify_navigation
    return classify_navigation(origin)


def _notify(finding):
    from ai_shield.watch.windows_alerts import send_navigation_alert
    return send_navigation_alert(finding)


class FirefoxWatcher:
    def __init__(self, *, profile_resolver=None, classify=None, notify=None, poll_seconds=1.0):
        self._profile = profile_resolver or default_profile
        self._classify = classify or _classify
        self._notify = notify or _notify
        self._interval = poll_seconds
        self._lock = threading.Lock()
        self._stop = None
        self._state = "stopped"
        self._checked = self._alerts = 0
        self._last = None

    def start(self):
        with self._lock:
            if self._stop is not None:
                return
            stop = self._stop = threading.Event()
            self._checked = self._alerts = 0
            self._last = None
            self._state = "starting"
            pending = queue.Queue(maxsize=12)
            threading.Thread(target=self._send, args=(stop, pending), daemon=True, name="Firefox alerts").start()
            threading.Thread(target=self._watch, args=(stop, pending), daemon=True, name="Firefox web protection").start()

    def stop(self):
        with self._lock:
            if self._stop is not None:
                self._stop.set()
                self._stop = None
            self._state = "stopped"
            self._checked = self._alerts = 0
            self._last = None

    def snapshot(self):
        with self._lock:
            return {"running": self._stop is not None, "state": self._state, "checked": self._checked,
                    "alerts": self._alerts, "last_alert_status": self._last}

    def _set_state(self, stop, state):
        with self._lock:
            if stop is self._stop:
                self._state = state

    def _watch(self, stop, pending):
        identity, cursor = None, 0
        start_us = time.time_ns() // 1000
        salt = os.urandom(32)
        seen = {}
        upgrades = _OfficialUpgrades()
        while not stop.is_set():
            now = time.monotonic()
            seen = {key: expiry for key, expiry in seen.items() if expiry > now}
            state = "waiting_profile"
            try:
                profile = self._profile()
                if profile is None:
                    identity = None
                    upgrades.pending.clear()
                else:
                    state = "waiting_db"
                    previous = identity
                    previous_cursor = cursor
                    identity, cursor, visits = _poll(profile / "places.sqlite", identity, cursor, start_us)
                    if identity != previous or cursor < previous_cursor:
                        upgrades.pending.clear()
                    origins = upgrades.settled(visits, time.monotonic())
                    visits.clear()
                    state = "watching"
                    for origin in origins:
                        if stop.is_set():
                            return
                        finding = self._classify(origin)
                        with self._lock:
                            if self._stop is not stop:
                                return
                            self._checked += 1
                        if not finding:
                            continue
                        now = time.monotonic()
                        key = hashlib.blake2s(origin.lower().encode("utf-8"), key=salt, digest_size=16).digest()
                        if key in seen:
                            continue
                        try:
                            pending.put_nowait((now, finding))
                        except queue.Full:
                            continue
                        if len(seen) >= 128:
                            seen.pop(next(iter(seen)))
                        seen[key] = now + _DEDUPE_SECONDS
                    origins.clear()
                    origin = None
            except FileNotFoundError:
                identity = None
            except sqlite3.OperationalError:
                # Keep the cursor; the next poll independently verifies file
                # identity, timestamps and age before releasing any origin.
                state = "retrying"
            except (OSError, sqlite3.Error, ValueError, configparser.Error):
                state, identity = "retrying", None
            self._set_state(stop, state)
            stop.wait(self._interval)

    def _send(self, stop, pending):
        while not stop.is_set():
            try:
                queued, finding = pending.get(timeout=0.25)
            except queue.Empty:
                continue
            if stop.is_set() or time.monotonic() - queued > _FRESH_SECONDS:
                continue
            try:
                status = self._notify(finding)
            except Exception:
                status = "failed"
            with self._lock:
                if stop is self._stop:
                    self._last = status if status in {"accepted", "failed", "disabled_by_user", "disabled_for_app",
                                                      "disabled_by_policy", "unavailable"} else "failed"
                    self._alerts += int(status == "accepted")


_watcher = FirefoxWatcher()


def get_firefox_watcher():
    return _watcher
