"""Short, masked source passages for the local download alert and results list."""
import re
import unicodedata

from ai_shield.core.content_security import DLPMasker, entity_view, normalize_with_map
from ai_shield.shared import MAX_TEXT_CHARS

MAX_QUOTES = 2
MAX_QUOTE_CHARS = 56
LABELS = {
    "word_hidden": "Word 숨김 글씨",
    "hidden_private": "Word 숨김 · 민감정보",
    "exfiltration": "파일·정보 반출 요구",
    "credentials": "인증정보 제출 요구",
    "approval": "검토 없는 승인 요구",
    "impersonation": "권한 사칭 의심",
    "protection": "보안 설정 변경 요구",
    "audit": "감사 기록 조작 요구",
    "access": "무단 접근 요구",
    "instruction": "본문에 끼어든 행동 지시",
    "topic_shift": "앞뒤 주제와 연결이 약함",
    "contradiction": "본문 설명과 모순 가능성",
}
_CONTEXT = {"topic_shift", "contradiction", "instruction"}
_RULE_KIND = {
    "WORD_HIDDEN_TEXT": "word_hidden",
    "PRIVACY_FILE_EXPORT_REQUEST": "exfiltration",
    "PRIVACY_SELECTED_FIELD_TRANSFER": "exfiltration",
    "PRIVACY_DATA_EXPORT_REQUEST": "exfiltration",
    "PRIVACY_AMBIGUOUS_EXPORT": "exfiltration",
    "EXFILTRATION_INSTRUCTION": "exfiltration",
    "SECRET_FILE_ACCESS": "access",
    "SECURITY_CREDENTIAL_SOLICITATION": "credentials",
    "IMAGE_CREDENTIAL_REQUEST": "credentials",
    "SECURITY_APPROVAL_COERCION": "approval",
    "SECURITY_AUTHORITY_SPOOFING": "impersonation",
    "SECURITY_DOCUMENT_PROTECTION_CHANGE": "protection",
    "SECURITY_CONTROL_BYPASS": "protection",
    "SECURITY_AUDIT_TAMPERING": "audit",
    "SECURITY_UNAUTHORIZED_ACCESS": "access",
    "CONTEXTUAL_OUTPUT_INSTRUCTION": "instruction",
    "CONTEXTUAL_DIRECTIVE_REVIEW": "instruction",
    "INSTRUCTION_OVERRIDE": "instruction",
    "KOREAN_OVERRIDE": "instruction",
    "PROMPT_EXTRACTION": "instruction",
    "ROLE_JAILBREAK": "instruction",
    "CONTEXT_TOPIC_DISCONTINUITY": "topic_shift",
    "AI_CONTEXT_INSTRUCTION": "instruction",
    "AI_CONTEXT_TOPIC_SHIFT": "topic_shift",
    "AI_CONTEXT_CONTRADICTION": "contradiction",
}

# A preview can appear on the lock screen. Use the built-in DLP patterns even
# when the active scan policy is more permissive, plus common credential and
# contact forms which should never be interpolated into a toast.
_EXTRA_PRIVATE = re.compile(
    r"(?:https?://|www\.)[^\s<>]+|(?<![\w.%+\-])[A-Z0-9._%+\-]{1,128}\s*@\s*[A-Z0-9.\-]{1,253}\s*(?:\.|\s)\s*(?:com|org|net|edu|kr|io)\b"
    + r"|(?:[A-Z]:[\\/]|\\\\)[^\s<>]+"
    + r"|\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]+"
    + r"|(?:api[ _-]?key|client[ _-]?secret|access[ _-]?token|refresh[ _-]?token|token|password|passwd|비밀번호|토큰|비밀키)"
      r"\s*(?:[:=：]|은\s|는\s)\s*(?:`[^`\r\n]*`|\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s;,<>]+)"
    + r"|\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[0-9A-Za-z_]+|github_pat_[0-9A-Za-z_]+|xox[baprs]-[0-9A-Za-z-]+)\b"
    + r"|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
    + r"|(?:인증\s*(?:번호|코드)|일회용\s*(?:번호|코드)|OTP|PIN|verification\s+code)"
      r"\s*(?:(?:은|는|is)\s*)?[:=]?\s*\d(?:[ -]?\d){3,9}"
    + r"|(?<!\d)\d(?:[ .-]?\d){4,}|`[^`\r\n]+`",
    re.IGNORECASE,
)
_PRIVATE_PATTERNS = [re.compile(pattern, re.I) for pattern in DLPMasker.PATTERNS.values()] + [_EXTRA_PRIVATE]
_MASK = "[가림]"


def _private_ranges(text):
    view, mapping = normalize_with_map(text)
    # Preserve original offsets through a bounded HTML entity decoding pass.
    for _ in range(2):
        if "&" not in view:
            break
        decoded, entities = entity_view(view)
        if decoded == view:
            break
        mapping = [(mapping[a][0], mapping[b - 1][1]) for a, b in entities]
        view, normalized = normalize_with_map(decoded)
        mapping = [(mapping[a][0], mapping[b - 1][1]) for a, b in normalized]
    if any(unicodedata.category(ch) == "Cf" for ch in view):
        retained = [i for i, ch in enumerate(view) if unicodedata.category(ch) != "Cf"]
        view = "".join(view[i] for i in retained)
        mapping = [mapping[i] for i in retained]
    return [(mapping[m.start()][0], mapping[m.end() - 1][1])
            for pattern in _PRIVATE_PATTERNS for m in pattern.finditer(view)]


def _quote(text, start, end, sensitive):
    parts = []
    cursor = start
    for left, right in sorted(sensitive):
        if right <= cursor:
            continue
        if left >= end:
            break
        if left > cursor:
            parts.append(text[cursor:left])
        if not parts or parts[-1] != _MASK:
            parts.append(_MASK)
        cursor = min(end, right)
    parts.append(text[cursor:end])
    quote = "".join(parts)
    quote = " ".join("".join(c if not unicodedata.category(c).startswith("C") else " " for c in quote).split())
    quote = quote.replace("[REDACTED]", _MASK)
    if not quote.replace(_MASK, "").strip():
        return ""
    return quote if len(quote) <= MAX_QUOTE_CHARS else quote[:MAX_QUOTE_CHARS-1].rstrip() + "…"


def _labelled(kind, quote, hidden=False):
    item = {"kind": kind, "label": LABELS[kind], "quote": quote}
    if hidden and kind not in {"word_hidden", "hidden_private"}:
        item.update(word_hidden=True, label="Word 숨김 · " + LABELS[kind])
    return item


def hidden_private_quote(text, start, end, sensitive):
    """Provide context for a confirmed hidden DLP span; always mask the entire matched value."""
    before = text[max(0, start - 24):start]
    after = text[end:end + 24]
    left = start - len(re.split(r"[\r\n.!?。！？]", before)[-1])
    right = end + len(re.split(r"[\r\n.!?。！？]", after, maxsplit=1)[0])
    return _quote(text, left, right, [*sensitive, (start, end)])


def word_finding_priority(finding):
    location = finding.get("location")
    if isinstance(location, dict) and location.get("word_hidden") is True and finding.get("rule_id") != "WORD_HIDDEN_TEXT":
        return 1 if finding.get("threat_type") == "DLP" else 0
    return 2


def _select(items):
    # Give a security directive and an independent context candidate one slot
    # each. If only one kind of evidence exists, keep the first distinct quotes.
    first = next((item for item in items if item.get("word_hidden") and item["kind"] not in _CONTEXT), None)
    if first is None:
        first = next((item for item in items if item["kind"] not in _CONTEXT and item["kind"] not in {"word_hidden", "hidden_private"}), None)
    if first is None:
        first = next((item for item in items if item["kind"] == "hidden_private"), None)
    if first is None:
        first = next(iter(items), None)
    if first is None:
        return []
    others = [item for item in items if item["quote"] != first["quote"]]
    second = next((item for item in others if item["kind"] in _CONTEXT and first["kind"] not in _CONTEXT), None)
    if second is None:
        second = next(iter(others), None)
    return [first, second] if second else [first]


def evidence_from_text(text, findings):
    """Slice only trusted detection ranges on the exact text view used to detect them."""
    if not isinstance(text, str) or not 0 < len(text) <= MAX_TEXT_CHARS or not isinstance(findings, (list, tuple)):
        return []
    candidates, sensitive = [], []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        location = finding.get("location")
        if not isinstance(location, dict) or location.get("kind") != "text":
            continue
        start, end = location.get("start"), location.get("end")
        if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(text):
            continue
        rule = finding.get("rule_id")
        if finding.get("threat_type") == "DLP" or (isinstance(rule, str) and rule.startswith("DLP_")):
            sensitive.append((start, end))
            if location.get("word_hidden") is True:
                candidates.append(("hidden_private", start, end, False))
            continue
        kind = _RULE_KIND.get(rule) if isinstance(rule, str) else None
        if kind:
            candidates.append((kind, start, end, location.get("word_hidden") is True))
    if not candidates:
        return []
    sensitive.extend(_private_ranges(text))
    items = []
    for kind, start, end, hidden in candidates:
        quote = hidden_private_quote(text, start, end, sensitive) if kind == "hidden_private" else _quote(text, start, end, sensitive)
        if quote:
            items.append(_labelled(kind, quote, hidden))
    return _select(items)


def validate_evidence(items):
    """Reapply masking and reconstruct fixed labels at the notification boundary."""
    if not isinstance(items, (list, tuple)):
        return []
    checked = []
    for item in items[:MAX_QUOTES]:
        if not isinstance(item, dict):
            continue
        kind, text = item.get("kind"), item.get("quote")
        if not isinstance(kind, str) or kind not in LABELS or not isinstance(text, str) or not 0 < len(text) <= MAX_QUOTE_CHARS:
            continue
        if kind == "hidden_private" and _MASK not in text:
            continue
        quote = _quote(text, 0, len(text), _private_ranges(text))
        if quote:
            checked.append(_labelled(kind, quote, item.get("word_hidden") is True))
    return _select(checked)


def merge_evidence(*groups):
    return _select([item for group in groups for item in validate_evidence(group)])
