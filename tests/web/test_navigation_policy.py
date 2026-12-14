import json
from pathlib import Path

import pytest

from ai_shield.web.navigation_policy import BRAND_LABELS, classify_navigation, official_redirect_brand

CASES = json.loads((Path(__file__).resolve().parents[1] / "navigation_origin_cases.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", CASES)
def test_shared_browser_and_native_origin_classification(case):
    origin, code, *brand = case
    wanted = {"level": "caution" if code == "HTTP_INSECURE" else "high", "code": code,
              "brand": next(iter(brand), None)} if code else None
    assert classify_navigation(origin) == wanted
    if brand:
        assert brand[0] in BRAND_LABELS


@pytest.mark.parametrize("value", [None, {}, "http://naver-login.example.invalid/record/233",
                                  "http://naver-login.example.invalid/?account=synthetic",
                                  "http://naver-login.example.invalid/#section", "http://example.invalid:99999"])
def test_native_classifier_requires_projected_origin(value):
    assert classify_navigation(value) is None


@pytest.mark.parametrize(("origin", "brand"), [
    ("https://www.naver.com", "네이버"), ("https://search.naver.com:443", "네이버"),
    ("http://nid.naver.com.:80", "네이버"), ("https://m.search.naver.com", "네이버"),
    ("https://NAVER.COM.", "네이버"), ("https://www。naver。com。", "네이버"),
    ("https://naver.com.example.invalid", None),
    ("https://example-naver.com", None), ("http://nid.naver.com:8080", None),
    ("https://who@naver.com", None), ("https://example.invalid/#naver.com", None),
    ("https://example.invalid/?q=naver.com", None), ("https://naver.com@office.invalid", None),
])
def test_verified_official_redirect_brand_requires_exact_host_boundary_and_standard_port(origin, brand):
    assert official_redirect_brand(origin) == brand


@pytest.mark.parametrize("origin", ["https://www。naver。com。", "https://nid．naver．com．", "https://검색.naver.com。"])
def test_idna_mapped_final_dot_on_official_naver_is_not_impersonation(origin):
    assert classify_navigation(origin) is None
    assert classify_navigation(origin.replace("https://", "http://"))["code"] == "HTTP_INSECURE"
