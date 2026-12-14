"""Sentence ranges in extracted prose, in original Python character offsets."""
import re


_BOUNDARY = re.compile(
    r"[\r\n]+|[.!?。！？]+|"
    r"(?:(?<=습니다)|(?<=합니다)|(?<=입니다)|(?<=됩니다)|(?<=하세요)|"
    r"(?<=했다)|(?<=한다)|(?<=됐다)|(?<=된다))"
    r"[ \t]+(?![ \t]|(?:라고|라는|라며|면서)\b)(?=[가-힣A-Za-z0-9])"
)


def sentence_ranges(text):
    start = 0
    for match in _BOUNDARY.finditer(text):
        a, b = match.span()
        if (match.group() == "." and a and b < len(text)
                and text[a - 1].isascii() and text[a - 1].isalnum()
                and text[b].isascii() and text[b].isalnum()):
            # 2.75, 2026.11.19 and example.org belong to the surrounding sentence.
            continue
        span = _trim(text, start, b)
        if span:
            yield span
        start = b
    span = _trim(text, start, len(text))
    if span:
        yield span


def _trim(text, start, end):
    while start < end and text[start].isspace():
        start += 1
    while start < end and text[end - 1].isspace():
        end -= 1
    if start < end and any(ch not in ".!?。！？" for ch in text[start:end]):
        return start, end
