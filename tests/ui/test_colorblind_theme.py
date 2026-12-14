import re

import pytest

from ai_shield.ui.enterprise_theme import theme_css


def _luminance(color):
    rgb = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in rgb]
    return sum(value * weight for value, weight in zip(linear, (0.2126, 0.7152, 0.0722)))


def _contrast(a, b):
    lo, hi = sorted((_luminance(a), _luminance(b)))
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.parametrize("mode", ["light", "dark"])
@pytest.mark.parametrize("colorblind", [False, True])
def test_text_palette_contrast_and_brightness(mode, colorblind):
    css = theme_css(mode, colorblind=colorblind)
    colors = dict(re.findall(r"--ui-([a-z-]+):(#[0-9a-f]{6})", css))
    pairs = [("ink", x) for x in ("canvas", "panel", "panel-soft", "field", "selected")]
    pairs += [("muted", x) for x in ("canvas", "panel", "field")]
    pairs += [("blue", "selected"), ("good", "good-bg"), ("warn", "warn-bg"), ("bad", "bad-bg")]
    for fg, bg in pairs:
        assert _contrast(colors[fg], colors[bg]) >= 4.5, (mode, colorblind, fg, bg)
    assert _contrast("#ffffff", colors["primary"]) >= 4.5
    assert (_luminance(colors["canvas"]) < 0.04) == (mode == "dark")
    assert ("border-bottom:2px dashed var(--ui-warn)" in css) == colorblind
    if not colorblind:
        assert css == theme_css(mode)
