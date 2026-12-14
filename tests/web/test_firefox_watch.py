import sqlite3
import time
from contextlib import closing
from types import SimpleNamespace

import pytest

from ai_shield.web import firefox_watch as watch


def us():
    return time.time_ns() // 1000


def wait_for(check):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.015)
    pytest.fail("Firefox watcher did not reach the expected state")


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "places.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript("""
            CREATE TABLE moz_origins(id INTEGER PRIMARY KEY, prefix TEXT, host TEXT);
            CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT, origin_id INTEGER);
            CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER,
                                          visit_type INTEGER, from_visit INTEGER DEFAULT 0);
        """)
        def visit(host="sample.test", *, prefix="http://", kind=1, when=None, commit=True, source=0):
            origin = db.execute("INSERT INTO moz_origins(prefix,host) VALUES(?,?)",(prefix,host)).lastrowid
            page = db.execute("INSERT INTO moz_places(url,title,origin_id) VALUES(?,?,?)",(
                "https://user:private@sample.test/path?secret=test#marker", "Private document title", origin)).lastrowid
            visit_id = db.execute("INSERT INTO moz_historyvisits(place_id,visit_date,visit_type,from_visit) VALUES(?,?,?,?)",(
                page, us() if when is None else when, kind, source)).lastrowid
            if commit:
                db.commit()
            return visit_id
        yield path, db, visit


def test_no_historical_replay_no_raw_fields_and_committed_only(db, monkeypatch):
    path, writer, visit = db
    visit("older.test")
    real_connect = sqlite3.connect
    def guarded_connect(database, *args, **kwargs):
        assert "?mode=ro&cache=private" in database and kwargs["uri"]
        conn = real_connect(database, *args, **kwargs)
        def authorize(action, table, field, *_):
            if action == sqlite3.SQLITE_READ and table == "moz_places" and field in {"url", "title"}:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK
        conn.set_authorizer(authorize)
        return conn
    monkeypatch.setattr(watch.sqlite3, "connect", guarded_connect)
    started = us()
    key, cursor, rows = watch._poll(path, None, 0, started)
    assert cursor == 1 and rows == []
    visit("new.test", commit=False)
    assert not watch._poll(path, key, cursor, started)[2]
    writer.commit()
    visit("old-import.test", when=started-1000)
    visit("future.test", when=us()+1_000_000_000)
    assert [v.origin for v in watch._poll(path, key, cursor, started)[2]] == ["http://new.test"]


@pytest.mark.parametrize("transition", range(11))
def test_records_normal_top_level_visits_only(db, transition):
    path, _, visit = db
    start = us()
    key, cursor, _ = watch._poll(path, None, 0, start)
    visit(kind=transition)
    assert bool(watch._poll(path, key, cursor, start)[2]) == (transition in {1,2,3,5,6,9})


@pytest.mark.parametrize("host", ["x.test/private", "x.test?secret", "a@x.test", "x.test#id",
                                  "x.test\\f", "x.test\n", "x"*301])
def test_ambiguous_origins_never_leave_the_reader(db, host):
    path, _, visit = db
    key, cursor, _ = watch._poll(path, None, 0, us())
    visit(host)
    assert watch._poll(path, key, cursor, 0)[2] == []


def test_no_replay_after_rotation_or_transient_sql_lock(db, monkeypatch):
    path, _, visit = db
    status = {"locked":False}
    real_poll = watch._poll
    def attempt(*args):
        if status["locked"]:
            raise sqlite3.OperationalError("simulated lock")
        return real_poll(*args)
    monkeypatch.setattr(watch, "_poll", attempt)
    origins, deliveries = [], []
    finding = {"code": "HTTP_INSECURE", "brand": None, "level": "caution"}
    w = watch.FirefoxWatcher(profile_resolver=lambda: path.parent, poll_seconds=.01,
                             classify=lambda origin: origins.append(origin) or finding,
                             notify=lambda message: deliveries.append(message) or "disabled_by_policy")
    try:
        visit("before.test")
        w.start(); w.start()
        wait_for(lambda: w.snapshot()["state"]=="watching")
        status["locked"] = True
        wait_for(lambda: w.snapshot()["state"]=="retrying")
        visit("new.test")
        status["locked"] = False
        wait_for(lambda: w.snapshot()["last_alert_status"]=="disabled_by_policy")
        visit("new.test")
        wait_for(lambda: w.snapshot()["checked"]==2)
        assert deliveries == [finding] and origins == ["http://new.test"]*2
        assert "test" not in repr(w.snapshot())
        assert real_poll(path, ("changed-file",), 0, 0)[2] == []
    finally:
        w.stop()
    assert w.snapshot()["state"]=="stopped" and w.snapshot()["checked"]==0
    visit("offline.test")
    try:
        w.start()
        wait_for(lambda: w.snapshot()["state"]=="watching")
        assert not w.snapshot()["checked"]
    finally:
        w.stop()


def test_default_profile_selection_ignores_unrelated_or_ambiguous_profiles(tmp_path):
    profile = tmp_path / "Profiles" / "a.default-release"
    profile.mkdir(parents=True)
    base = "[Profile0]\nPath=Profiles/old.default\nIsRelative=1\nDefault=1\n[Profile1]\nPath=Profiles/a.default-release\nIsRelative=1\n"
    (tmp_path/"profiles.ini").write_text(base+"[InstallA]\nDefault=Profiles/a.default-release\n")
    assert watch.default_profile(tmp_path)==profile
    (tmp_path/"profiles.ini").write_text(base)
    (tmp_path/"installs.ini").write_text("[A]\nDefault=Profiles/a.default-release\n")
    assert watch.default_profile(tmp_path)==profile
    (tmp_path/"installs.ini").write_text("[A]\nDefault=Profiles/a.default-release\n[B]\nDefault=Profiles/old.default\n")
    assert watch.default_profile(tmp_path) is None


@pytest.mark.parametrize("selected", ["Profiles/../other","//server/Profiles/user","D:/accounts/test","Profiles/f:stream"])
def test_profile_resolution_rejects_nonlocal_values(tmp_path, selected):
    (tmp_path/"profiles.ini").write_text(f"[Profile0]\nPath={selected}\nIsRelative=1\n[InstallA]\nDefault={selected}\n")
    assert watch.default_profile(tmp_path) is None


def test_closed_history_is_not_modified(db, tmp_path):
    # Copy SQLite's checkpoint into a separate, closed DB with no sidecars.
    _, writer, visit = db
    visit()
    other = tmp_path/"closed"
    other.mkdir()
    path = other/"places.sqlite"
    with closing(sqlite3.connect(path)) as dest:
        writer.backup(dest)
    original = path.read_bytes()
    key, cursor, rows = watch._poll(path, None, 0, us())
    assert not watch._poll(path, key, cursor, us())[2] and not rows
    assert path.read_bytes() == original and list(other.iterdir()) == [path]


def test_bursts_select_recent_visits_and_exclude_stale_rows(db):
    path, _, visit = db
    key, cursor, _ = watch._poll(path, None, 0, 0)
    for i in range(80):
        visit(f"{i}.test")
    visit("delayed.test", when=us() - (watch._FRESH_SECONDS+1)*1_000_000)
    _, last, origins = watch._poll(path, key, cursor, 0)
    assert last == 81 and len(origins) == watch._BATCH - 1
    assert origins[0].origin == "http://17.test" and origins[-1].origin == "http://79.test"


@pytest.mark.parametrize("kind", [5, 6])
@pytest.mark.parametrize("across_polls", [True, False])
def test_official_upgrade_cancels_only_the_redirecting_visit(db, kind, across_polls):
    from ai_shield.web.navigation_policy import classify_navigation
    path, _, visit = db
    key, cursor, _ = watch._poll(path, None, 0, 0)
    window = watch._OfficialUpgrades()
    source = visit("naver.com")
    if across_polls:
        key, cursor, batch = watch._poll(path, key, cursor, 0)
        assert window.settled(batch, 10) == []
    visit("search.naver.com", prefix="https://", kind=kind, source=source)
    _, _, batch = watch._poll(path, key, cursor, 0)
    settled = window.settled(batch, 11)
    assert settled == ["https://search.naver.com"] and not any(map(classify_navigation, settled))
    assert window.settled([], 20) == []


@pytest.mark.parametrize(("host", "kind", "correct_source"), [
    ("nid.naver.com", 1, True), ("nid.naver.com", 2, True), ("nid.naver.com", 6, False),
    ("naver.com.example.invalid", 5, True), ("secure.kbstar.com", 5, True), ("nid.naver.com:8443", 5, True),
])
def test_unrelated_destinations_do_not_silence_an_official_http_visit(db, host, kind, correct_source):
    from ai_shield.web.navigation_policy import classify_navigation
    path, _, visit = db
    key, cursor, _ = watch._poll(path, None, 0, 0)
    source = visit("naver.com")
    visit(host, prefix="https://", kind=kind, source=source if correct_source else source + 20)
    _, _, batch = watch._poll(path, key, cursor, 0)
    window = watch._OfficialUpgrades()
    assert window.settled(batch, 0) == ["https://" + host]
    assert window.settled([], 2.01) == ["http://naver.com"]
    assert classify_navigation("http://naver.com")["code"] == "HTTP_INSECURE"


def test_lookalike_redirecting_to_official_https_still_warns_immediately(db):
    from ai_shield.web.navigation_policy import classify_navigation
    path, _, visit = db
    key, cursor, _ = watch._poll(path, None, 0, 0)
    source = visit("naver-login.example.invalid")
    visit("www.naver.com", prefix="https://", kind=5, source=source)
    window = watch._OfficialUpgrades()
    _, _, batch = watch._poll(path, key, cursor, 0)
    results = [classify_navigation(origin) for origin in window.settled(batch, 10)]
    assert results == [{"level": "high", "code": "BRAND_IMPERSONATION", "brand": "네이버"}, None]


def test_pending_official_http_is_not_an_exception_for_later_insecure_hops():
    window = watch._OfficialUpgrades()
    assert not window.settled([watch._Visit(1, None, "http://naver.com"),
                               watch._Visit(2, 1, "http://www.naver.com")], 5)
    assert window.settled([], 7.01) == ["http://www.naver.com"]
    assert not window.pending


def test_repeat_warning_after_short_deduplication_window(db, monkeypatch):
    path, _, visit = db
    clock = [1000.0]
    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: clock[0], time_ns=time.time_ns))
    observed = []
    w = watch.FirefoxWatcher(profile_resolver=lambda: path.parent, poll_seconds=.01,
                             classify=lambda _: {"level":"caution", "code":"HTTP_INSECURE", "brand":None},
                             notify=lambda finding: observed.append(finding) or "accepted")
    try:
        w.start()
        wait_for(lambda: w.snapshot()["state"]=="watching")
        visit()
        wait_for(lambda: w.snapshot()["alerts"]==1)
        visit()
        wait_for(lambda: w.snapshot()["checked"]==2)
        assert len(observed) == 1
        clock[0] += watch._DEDUPE_SECONDS + 1
        visit()
        wait_for(lambda: w.snapshot()["alerts"]==2)
    finally:
        w.stop()
