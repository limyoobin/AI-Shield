from ai_shield.ui.dashboard_state import capture_cards, metric_counts, remember_scan


def test_rerun_and_replay_do_not_double_count():
    registry={}
    result={"scan_id":"scan-one","findings":[{"rule_id":"DLP_EMAIL","threat_type":"DLP"}]}
    remember_scan(registry,result)
    remember_scan(registry,result)
    # Replay result deliberately has no new top-level scan_id and isn't registered.
    remember_scan(registry,{"match":True,"replay":{"scan_id":"replay-only"}})
    assert metric_counts(registry)=={"scans":1,"structure":0,"dlp":1,"actions":0}


def test_capture_cards_all_reference_current_run():
    session={"demo_session_id":"current-run","paste":{"scan_id":"paste-now"},
             "file":{"scan_id":"file-now"},"rag":{"trace":[]},"audit":[]}
    cards=capture_cards(session)
    assert len(cards)==4
    assert {card["demo_session_id"] for card in cards}=={"current-run"}
    assert cards[0]["result"]["scan_id"]=="paste-now"
    assert cards[1]["result"]["scan_id"]=="file-now"
