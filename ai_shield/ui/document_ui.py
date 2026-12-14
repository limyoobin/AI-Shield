"""Escaped document presentation, using the shared enterprise design system."""
from __future__ import annotations

import html

from ai_shield.ui.enterprise_theme import DOCUMENT_CSS as CSS
from ai_shield.ui.enterprise_theme import REPORT_CSS, SHELL_CSS, theme_css

BRAND_MARKUP = '<div class="document-brand"><span class="document-brand-icon"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="m12 2 8 4v6c0 5-8 10-8 10S4 17 4 12V6l8-4Z" stroke="currentColor" stroke-width="1.6"/><path d="m8.5 12 2.5 2.5 4.5-5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg></span><span>AI Shield</span><small>문서 보안</small></div>'

def shell_css():
    return SHELL_CSS + REPORT_CSS


__all__ = [
    "BRAND_MARKUP", "CSS", "TRUST_MARKUP", "FOOTER_MARKUP", "esc", "hero_markup",
    "paper_markup", "progress_markup", "shell_css", "theme_css",
]

def esc(value):
    return html.escape(str(value))


def progress_markup(stage):
    labels = ["문서 입력", "검토", "결과"]
    parts = []
    for index, label in enumerate(labels, 1):
        state = "current" if index == stage else "complete" if index < stage else ""
        if parts:
            parts.append('<span class="connector"></span>')
        parts.append(f'<span class="doc-step {state}"><i>{"✓" if index < stage else index}</i>{label}</span>')
    return '<div class="doc-progress" aria-label="검토 진행 단계">' + "".join(parts) + "</div>"


def hero_markup(title, description, compact=False):
    return f'<div class="doc-hero {"compact" if compact else ""}"><h1>{esc(title).replace(chr(10), "<br>")}</h1><p>{esc(description)}</p></div>'


def paper_markup(text, findings, selected_id=None, decisions=None):
    """Preserve every source character; only escaped exact ranges are marked."""
    decisions = decisions or {}
    valid = []
    for finding in findings:
        location = finding.get("location", {})
        start, end = location.get("start"), location.get("end")
        if type(start) is int and type(end) is int and 0 <= start < end <= len(text):
            valid.append((start, end, finding.get("id", "")))
    # Split at range boundaries so overlapping security/context spans remain valid HTML.
    boundaries = sorted({0, len(text)} | {point for start, end, _ in valid for point in (start, end)})
    pieces = []
    for start, end in zip(boundaries, boundaries[1:]):
        active = [identity for left, right, identity in valid if left <= start and right >= end]
        value = esc(text[start:end])
        if active:
            state = "selected" if selected_id in active else "removed" if any(decisions.get(identity) == "remove" for identity in active) else "kept" if all(decisions.get(identity) == "keep" for identity in active) else ""
            value = f'<mark class="{state}">{value}</mark>'
        pieces.append(value)
    return '<div class="doc-paper"><div class="doc-paper-head"><strong>원문</strong><span>'+f'{len(text):,}자'+'</span></div><div class="doc-paper-text">'+"".join(pieces)+'</div></div>'


TRUST_MARKUP = '<div class="doc-trust-note"><svg viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M4 7V5a4 4 0 0 1 8 0v2M3 7h10v7H3V7Z" stroke="currentColor" stroke-width="1.3"/></svg>입력한 문서는 이 PC에서 처리해요</div>'
FOOTER_MARKUP = '<div class="doc-footer"><span>AI Shield · 문서 검토 도구</span><span>기본 검사: 오프라인 규칙 · 로컬 AI: 선택 연결</span></div>'
