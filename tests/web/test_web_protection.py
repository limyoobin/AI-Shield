from unittest.mock import Mock

import pytest

from ai_shield.ui.web_protection import FirefoxControl
from ai_shield.watch.windows_alerts import _navigation_payload


def test_only_enablement_persists_and_stop_revokes(tmp_path):
    marker = tmp_path / "config" / "firefox_web_alerts.enabled"
    first = Mock()
    active = FirefoxControl(first, marker)
    active.restore()
    first.start.assert_not_called()
    active.set_enabled(True)
    assert marker.read_bytes() == b""
    resumed = Mock()
    following = FirefoxControl(resumed, marker)
    following.restore()
    following.restore()
    resumed.start.assert_called_once()
    following.set_enabled(False)
    assert not marker.exists()
    resumed.stop.assert_called_once()


def test_alerts_show_fixed_reasons_and_never_echo_visited_address():
    raw = "private.example.invalid/path?account=placeholder"
    finding = {"code": "BRAND_IMPERSONATION", "brand": "네이버", "url": raw}
    payload = _navigation_payload(finding)
    assert "네이버 사칭 의심" in payload["title"]
    assert raw not in str(payload) and payload["view"] == "web"
    http = _navigation_payload({"code": "HTTP_INSECURE", "brand": raw})
    assert "HTTP" in http["message"] and "사칭" not in str(http) and raw not in str(http)
    with pytest.raises(ValueError):
        _navigation_payload({**finding, "brand": raw})
