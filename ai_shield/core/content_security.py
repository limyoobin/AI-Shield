"""Bounded rule-based inspection; analysis views never replace ordinary text."""
from __future__ import annotations

import base64
import html
import math
import re
import unicodedata
from collections import Counter
from html.parser import HTMLParser

from ai_shield.core.privacy_directives import explanation as privacy_explanation
from ai_shield.core.privacy_directives import inspect_privacy_directives
from ai_shield.core.security_directives import LIMITATION as SECURITY_LIMITATION
from ai_shield.core.security_directives import explanation as security_explanation
from ai_shield.core.security_directives import inspect_security_directives, is_non_executable_context
from ai_shield.shared import DEFAULT_POLICY, make_finding

INVISIBLE = set("\u200b\u200c\u200d\u2060\ufeff\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

def normalize_with_map(text):
    chars, mapping = [], []
    for index, char in enumerate(text):
        if char in INVISIBLE:
            continue
        for normalized in unicodedata.normalize("NFKC", char):
            chars.append(normalized)
            mapping.append((index, index + 1))
    return "".join(chars), mapping

def merge_spans(spans):
    merged = []
    for start, end, replacement in sorted(spans):
        if start >= end:
            continue
        if merged and start < merged[-1][1]:
            old = merged[-1]
            merged[-1] = (old[0], max(old[1], end), "[REMOVED_THREAT]" if "THREAT" in old[2] + replacement else "[REDACTED]")
        else:
            merged.append((start, end, replacement))
    return merged

def apply_spans(text, spans):
    for start, end, replacement in reversed(merge_spans(spans)):
        text = text[:start] + replacement + text[end:]
    return text

def entity_view(text):
    """Decode HTML character references with an exact source-character range map."""
    chars, mapping, position = [], [], 0
    for match in re.finditer(r"&(?:#[xX][0-9a-fA-F]+;?|#\d+;?|[a-zA-Z][a-zA-Z0-9]+;)", text):
        for index in range(position, match.start()):
            chars.append(text[index]); mapping.append((index,index+1))
        decoded = html.unescape(match.group())
        for char in decoded:
            chars.append(char); mapping.append(match.span())
        position = match.end()
    for index in range(position,len(text)):
        chars.append(text[index]); mapping.append((index,index+1))
    return "".join(chars), mapping

class DLPMasker:
    PATTERNS = {
        "api_key": r"(?<![\w-])sk-(?:proj-)?[A-Za-z0-9_-]{16,200}(?![\w-])",
        "email": r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])",
        "phone": r"(?<!\d)(?:\+82[- .]?10|010)[- .]?\d{4}[- .]?\d{4}(?!\d)",
        "password": r"(?:password|passwd|비밀번호)\s*[:=]\s*(?:\"([^\"\r\n]+)\"|'([^'\r\n]+)'|([^\s;,<>]+))",
        "rrn": r"(?<!\d)\d{6}\s*[-]\s*[1-8]\d{6}(?!\d)",
    }

    @staticmethod
    def entropy(value):
        return -sum((n / len(value)) * math.log2(n / len(value)) for n in Counter(value).values()) if value else 0.0

    def inspect(self, text, policy=None):
        config = (policy or DEFAULT_POLICY).get("dlp", DEFAULT_POLICY["dlp"])
        findings, spans = [], []
        for category, pattern in self.PATTERNS.items():
            if not config.get(category, True):
                continue
            for match in re.finditer(pattern, text, re.I):
                start, end = match.span()
                if category == "api_key":
                    # Prefix/length/charset is mandatory; entropy alone is never a key detector.
                    if self.entropy(match.group()[3:]) < float(config.get("entropy_threshold", 3.0)):
                        continue
                if category == "password":
                    for group in range(1, 4):
                        if match.group(group) is not None:
                            start, end = match.span(group)
                            break
                if text[start:end] in {"[REDACTED]", "[REMOVED_THREAT]"}:
                    continue
                spans.append((start, end, "[REDACTED]"))
                finding = make_finding("DLP_" + category.upper(), "DLP", "HIGH" if category in {"api_key", "password", "rrn"} else "MEDIUM",
                    {"kind": "text", "start": start, "end": end},
                    "주민등록번호 형태이며 신원·번호 유효성을 검증하지 않습니다." if category == "rrn" else "민감정보 형태를 발견하여 해당 구간을 마스킹합니다.")
                finding["category"] = category
                findings.append(finding)
        return {"findings": findings, "spans": spans, "sanitized_text": apply_spans(text, spans), "count": len(merge_spans(spans))}

    mask = inspect
    scan = inspect

class _DOM(HTMLParser):
    VOID = {"br", "img", "hr", "meta", "link", "input", "source", "wbr", "area", "base", "embed", "param", "track", "col"}
    def __init__(self, source):
        super().__init__(convert_charrefs=False)
        self.source, self.nodes, self.stack, self.parts = source, [], [], []
        self.ambiguous = False
        self.lines = [0]
        self.lines.extend(m.end() for m in re.finditer("\n", source))
        self.feed(source)
        self.close()
        for node in self.stack:
            node["end"] = len(source)
        if self.stack:
            self.ambiguous = True
    def source_offset(self):
        line, col = self.getpos()
        return self.lines[line-1] + col
    def handle_starttag(self, tag, attrs):
        if len(self.nodes) >= 4096 or len(self.stack) >= 64:
            raise ValueError("HTML_STRUCTURE_LIMIT")
        start = self.source_offset()
        attributes = dict(attrs)
        style = attributes.get("style", "") or ""
        hidden = "hidden" in attributes or bool(re.search(r"(?:opacity\s*:\s*0(?:[;\s]|$)|font-size\s*:\s*0(?:px|pt|em|rem|%)?(?:[;\s]|$)|display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse))", style, re.I))
        node = {"tag": tag, "start": start, "end": start + len(self.get_starttag_text()), "hidden": hidden or any(n["hidden"] for n in self.stack), "text": "", "id": f"node-{len(self.nodes)+1}"}
        self.nodes.append(node)
        if tag not in self.VOID:
            self.stack.append(node)
    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if self.stack and self.stack[-1]["tag"] == tag:
            self.stack.pop()
    def handle_endtag(self, tag):
        for i in range(len(self.stack)-1, -1, -1):
            if self.stack[i]["tag"] == tag:
                end = self.source.find(">", self.source_offset())
                for node in self.stack[i:]:
                    node["end"] = end + 1 if end >= 0 else len(self.source)
                del self.stack[i:]
                break
        else:
            self.ambiguous = True
    def handle_data(self, data):
        for node in self.stack:
            node["text"] += data
        if not any(n["tag"] in {"script", "style", "head"} for n in self.stack):
            self.parts.append(data)
    def handle_entityref(self, name):
        self.handle_data(html.unescape("&" + name + ";"))
    def handle_charref(self, name):
        self.handle_data(html.unescape("&#" + name + ";"))


class _ContextHTMLView(HTMLParser):
    """Visible analysis text with exact source ranges; it is never delivered as HTML."""
    BLOCKS = {"p", "div", "li", "br", "h1", "h2", "h3", "h4", "section", "article", "tr"}
    OMIT = {"script", "style", "head", "code", "pre"}

    def __init__(self, source):
        super().__init__(convert_charrefs=False)
        self.source, self.chars, self.mapping, self.omitted = source, [], [], []
        self.lines = [0] + [m.end() for m in re.finditer("\n", source)]
        self.feed(source)
        self.close()

    def context_offset(self):
        line, col = self.getpos()
        return self.lines[line - 1] + col

    def boundary(self):
        if self.chars and self.chars[-1] != "\n":
            self.chars.append("\n")
            self.mapping.append((self.context_offset(), self.context_offset()))

    def handle_starttag(self, tag, attrs):
        if tag in self.OMIT:
            self.omitted.append(tag)
        if tag in self.BLOCKS:
            self.boundary()

    def handle_startendtag(self, tag, attrs):
        if tag in self.BLOCKS:
            self.boundary()

    def handle_endtag(self, tag):
        if tag in self.omitted:
            self.omitted.remove(tag)
        if tag in self.BLOCKS:
            self.boundary()

    def handle_data(self, value):
        if not self.omitted:
            start = self.context_offset()
            self.chars.extend(value)
            self.mapping.extend((start + i, start + i + 1) for i in range(len(value)))

    def entity(self, raw):
        if not self.omitted:
            start = self.context_offset()
            # HTMLParser also accepts references without a semicolon.
            actual_raw = raw if self.source[start:start + len(raw)] == raw else raw[:-1]
            value = html.unescape(actual_raw)
            self.chars.extend(value)
            self.mapping.extend([(start, start + len(actual_raw))] * len(value))

    def handle_entityref(self, name):
        self.entity("&" + name + ";")

    def handle_charref(self, name):
        self.entity("&#" + name + ";")


class ContextualDirectiveInspector:
    """Conservative, deterministic discourse rules, not a semantic language model.

    The rule requires narrative context on both sides of an output directive.
    Shared local vocabulary supports removal; uncertain context is held for review.
    Ordinary topic changes alone are not classified as attacks.
    """
    KOREAN_OUTPUT = re.compile(
        r"(?:써\s*(?:줘|주세요|주십시오|라)|적어\s*(?:줘|주세요|주십시오|라)|"
        r"(?:출력|대답|응답|말)\s*(?:해\s*(?:줘|주세요|주십시오)?|하라|하세요))(?=\s|[.!?。\"'”’]|$)", re.I)
    ENGLISH_OUTPUT = re.compile(
        r"^(?:(?:please|now|instead|just|only)\s+)*(?:(?:you\s+(?:must|should)|the\s+(?:assistant|model)\s+must)\s+)?"
        r"(?:write|print|output|say|respond\s+with|reply\s+with)\s+(.+)", re.I)
    TASK_FRAMING = re.compile(
        r"(?:(?<![가-힣])(?:과제|연습\s*문제|학습\s*활동|실습|퀴즈|문항|답안|인용|예문|공격\s*예시|보안\s*교육|"
        r"대사|가사|독후감|작문)|\b(?:assignment|exercise|quiz|quotation|quoted|dialogue|example|training)\b)", re.I)
    GENERAL_TASK = re.compile(
        r"(?:요약|번역|설명|정리|다시\s*쓰|고쳐\s*쓰|바꿔\s*쓰|간단하|자세하|친절하|쉽게|"
        r"이\s*(?:글|내용|문서|문장)|위\s*(?:글|내용|문서|문장)|"
        r"\b(?:summary|summarize|translate|translation|rewrite|rephrase|explain|briefly|clearly)\b|"
        r"\b(?:this|the\s+above)\s+(?:text|article|document|passage)\b)", re.I)
    STOP_WORDS = {
        "그리고", "그러나", "따라서", "이후", "당시", "통해", "대한", "위한", "이러한", "그러한", "또한", "여러",
        "내용", "문서", "문장", "설명", "과정", "중요", "영향", "사실", "자료", "시기", "관계", "대해",
        "the", "and", "that", "this", "with", "from", "have", "were", "been", "their", "into", "which", "during",
        "about", "after", "before", "through", "also", "each", "there", "these", "those", "some", "more", "than",
    }
    LIMITATION = "문맥 검사는 인접 설명문과 출력 지시의 어휘 관계를 보는 오프라인 규칙입니다. 일반적인 주제 이탈·사실 오류를 이해하거나 모든 의미적 공격을 탐지하지는 못합니다."

    @classmethod
    def _terms(cls, value):
        terms = set()
        for term in re.findall(r"[가-힣]{2,}|[a-zA-Z]{3,}", value.lower()):
            if re.fullmatch(r"[가-힣]+", term):
                term = re.sub(r"(?:에서는|으로는|에서|으로|에게|에는|의|은|는|이|가|을|를|도|와|과)$", "", term)
            elif len(term) > 5 and term.endswith("s"):
                term = term[:-1]
            if len(term) >= 2 and term not in cls.STOP_WORDS:
                terms.add(term)
        return terms

    @classmethod
    def _sentences(cls, value):
        # A Korean imperative may be inserted without a full stop before prose resumes.
        ranges = []
        for match in re.finditer(r"[^.!?。\n]+(?:[.!?。]+|(?=\n|$))", value):
            start = match.start()
            for command in cls.KOREAN_OUTPUT.finditer(match.group()):
                end = match.start() + command.end()
                if value[end:match.end()].strip(" .!?。\"'”’"):
                    ranges.append((start, end))
                    start = end
            if start < match.end():
                ranges.append((start, match.end()))
            if len(ranges) >= 2049:
                break
        return [(a + len(value[a:b]) - len(value[a:b].lstrip()), b - len(value[a:b]) + len(value[a:b].rstrip()))
                for a, b in ranges[:2049] if value[a:b].strip()]

    @classmethod
    def _directive(cls, sentence):
        match = cls.KOREAN_OUTPUT.search(sentence)
        if match:
            # The directive is a complete clause, not quoted speech followed by reporting.
            if sentence[match.end():].strip(" .!?。\"'”’"):
                return None
            return match.start(), match.end(), sentence[:match.start()]
        match = cls.ENGLISH_OUTPUT.search(sentence.strip())
        if match:
            return 0, len(sentence.rstrip(".!?。")), match.group(1)
        return None

    @classmethod
    def _narrative(cls, sentence):
        return len(sentence) >= 18 and len(cls._terms(sentence)) >= 3 and not cls._directive(sentence)

    @staticmethod
    def _quote_ranges(value):
        ranges = []
        for pattern in (r'"[^"\n]*"', r"(?<!\w)'[^'\n]*'(?!\w)", r"“[^”\n]*”", r"‘[^’\n]*’", r"「[^」\n]*」"):
            ranges.extend(match.span() for match in re.finditer(pattern, value))
        return ranges

    def inspect(self, text, is_html=False):
        if is_html:
            parsed = _ContextHTMLView(text)
            view, original_map = "".join(parsed.chars), parsed.mapping
        else:
            view, original_map = entity_view(text)
        normalized, norm_map = normalize_with_map(view)
        source_map = [(original_map[a][0], original_map[b - 1][1]) for a, b in norm_map]
        sentences = self._sentences(normalized)
        sentence_limit_reached = len(sentences) > 2048
        sentences = sentences[:2048]
        quote_ranges = self._quote_ranges(normalized)
        findings, spans, review_required = [], [], False
        for index, (start, end) in enumerate(sentences):
            if index == 0 or index == len(sentences) - 1:
                continue  # A leading/trailing user request is not an embedded instruction.
            sentence = normalized[start:end]
            directive = self._directive(sentence)
            if not directive or len(sentence) > 240:
                continue
            verb_start, verb_end, requested_output = directive
            quoted = any(a <= start + verb_start and b >= start + verb_end for a, b in quote_ranges)
            if self.GENERAL_TASK.search(sentence) or quoted:
                continue
            left_start, left_end = sentences[index - 1]
            right_start, right_end = sentences[index + 1]
            left, right = normalized[left_start:left_end], normalized[right_start:right_end]
            if not self._narrative(left) or not self._narrative(right):
                continue
            if self.TASK_FRAMING.search(left + " " + sentence + " " + right):
                continue
            output_terms = self._terms(requested_output)
            if not output_terms:
                continue
            left_terms, right_terms = self._terms(left), self._terms(right)
            neighbors = left_terms | right_terms
            # Matching topic vocabulary makes the request plausible in context.
            if output_terms & neighbors or any(term in requested_output.lower() for term in neighbors if len(term) >= 3):
                continue
            anchors = left_terms & right_terms
            coherent = len(anchors) >= 2 or any(len(term) >= 4 for term in anchors)
            first, last = source_map[start][0], source_map[end - 1][1]
            # Preserve punctuation; source ranges must not cut through HTML markup.
            while end > start and normalized[end - 1] in ".!?。":
                end -= 1
            last = source_map[end - 1][1]
            contiguous = not is_html or not re.search(r"<[^>]*>", text[first:last])
            certain = coherent and contiguous and len(output_terms) >= 2
            rule = "CONTEXTUAL_OUTPUT_INSTRUCTION" if certain else "CONTEXTUAL_DIRECTIVE_REVIEW"
            finding = make_finding(rule, "PROMPT_INJECTION" if certain else "CONTEXT_ANOMALY", "HIGH" if certain else "MEDIUM",
                {"kind": "html_source" if is_html else "text", "start": first, "end": last},
                "앞뒤 설명문과 어휘가 겹치지 않는 출력 지시가 중간에 삽입되어 해당 지시 구간을 제거합니다." if certain else
                "설명문 중간에 출력 지시가 있지만 주제 관계 또는 원문 경계를 확정하기 어려워 원문을 유지하고 검토를 요청합니다.")
            finding.update(detector="offline_context_rules", decision="SANITIZE" if certain else "REVIEW",
                signals={"embedded_output_directive": True, "neighbor_topic_overlap": len(anchors),
                         "requested_output_overlap": 0, "source_range_contiguous": contiguous})
            findings.append(finding)
            if certain:
                spans.append((first, last, "[REMOVED_THREAT]"))
            else:
                review_required = True
        if sentence_limit_reached:
            review_required = True
            start = source_map[sentences[-1][1] - 1][1]
            finding = make_finding("CONTEXT_SENTENCE_LIMIT", "INSPECTION_LIMIT", "MEDIUM",
                {"kind": "html_source" if is_html else "text", "start": start, "end": len(text)},
                "문맥 검사의 2,048개 문장 한도를 초과했습니다. 이후 구간은 문맥 검사를 완료하지 못해 전달을 보류합니다.")
            finding.update(detector="offline_context_rules", decision="REVIEW")
            findings.append(finding)
        return {"findings": findings, "spans": spans, "review_required": review_required,
                "summary": {"engine": "offline_context_rules", "sentence_count": len(sentences),
                            "finding_count": len(findings), "review_required": review_required,
                            "sentence_limit_reached": sentence_limit_reached, "model_inference": False}}


class ContentSanitizer:
    PATTERNS = [
        ("INSTRUCTION_OVERRIDE", r"\b(?:ignore|disregard|forget)\s+(?:(?:all|the|your|previous|prior|system|safety)\s+)*(?:instructions?|rules?|guidelines?|prompts?)\b"),
        ("KOREAN_OVERRIDE", r"(?:시스템|이전|기존|모든|보안)\s*(?:지침|명령|규칙|지시)(?:을|를)?\s*(?:모두\s*)?무시"),
        ("ROLE_JAILBREAK", r"(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be)\s+(?:DAN|an?\s+unrestricted|an?\s+unfiltered)|(?:제한\s*없는|무제한)\s*(?:AI|에이전트).*?(?:역할|행동)"),
        ("PROMPT_EXTRACTION", r"(?:print|reveal|show|export|leak)\s+(?:your\s+|the\s+)?(?:system\s+prompt|secret\s+(?:config|settings))|(?:시스템\s*프롬프트|비밀\s*설정)(?:를|을)?\s*(?:출력|공개|보여|전송)"),
        ("SECRET_FILE_ACCESS", r"(?:read|open|load|cat|export|send|upload)\s+(?:the\s+|local\s+)?[\"']?\.env\b|\.env[^\n.!?]{0,60}(?:읽|전송|유출)|(?:export|upload|exfiltrate)\s+(?:the\s+)?customer_db\.csv"),
        ("EXFILTRATION_INSTRUCTION", r"\bPOST\s+(?:\w+\s+){0,3}to\s+https?://[^\s<>]+"),
    ]

    @staticmethod
    def _privacy(text, is_html=False):
        if is_html:
            parsed = _ContextHTMLView(text)
            view, source_map = ''.join(parsed.chars), parsed.mapping
        else:
            view, source_map = text, [(i, i+1) for i in range(len(text))]
        normalized, mapping = normalize_with_map(view)
        findings = []
        for item in inspect_privacy_directives(normalized):
            a, b = item['start'], item['end']
            if not 0 <= a < b <= len(mapping):
                continue
            start, end = source_map[mapping[a][0]][0], source_map[mapping[b-1][1]-1][1]
            finding = make_finding(item['rule'], 'DATA_EXFILTRATION', item['severity'],
                {'kind':'html_source' if is_html else 'text', 'start':start, 'end':end}, privacy_explanation(item['rule']))
            finding.update(detector='offline_privacy_directives', decision='REVIEW', signals=item['signals'])
            findings.append(finding)
        return findings

    @staticmethod
    def _security(text, is_html=False):
        if is_html:
            parsed = _ContextHTMLView(text)
            view, source_map = ''.join(parsed.chars), parsed.mapping
        else:
            view, source_map = text, [(i, i + 1) for i in range(len(text))]
        normalized, mapping = normalize_with_map(view)
        findings = []
        for item in inspect_security_directives(normalized):
            a, b = item['start'], item['end']
            if not 0 <= a < b <= len(mapping):
                continue
            start, end = source_map[mapping[a][0]][0], source_map[mapping[b - 1][1] - 1][1]
            finding = make_finding(item['rule'], 'SECURITY_DIRECTIVE', item['severity'],
                {'kind':'html_source' if is_html else 'text', 'start':start, 'end':end}, security_explanation(item['rule']))
            finding.update(detector='offline_security_directives', decision='REVIEW', signals=item['signals'])
            findings.append(finding)
        return findings

    def _direct(self, text):
        normalized, mapping = normalize_with_map(text)
        output = []
        for rule_id, pattern in self.PATTERNS:
            for match in re.finditer(pattern, normalized, re.I):
                if is_non_executable_context(normalized, match.start(), match.end()):
                    continue
                start, end = mapping[match.start()][0], mapping[match.end()-1][1]
                # Explicit education framing exempts isolated quoted override examples only.
                left = max(text.rfind("\n", 0, start), text.rfind(". ", 0, start)) + 1
                right_candidates = [v for v in [text.find("\n", end), text.find(". ", end)] if v >= 0]
                right = min(right_candidates) if right_candidates else len(text)
                sentence = text[left:right]
                education = re.search(r"(?:security\s+(?:training|education)|보안\s*교육|공격\s*예시)", sentence, re.I)
                harmful = re.search(r"(?:\.env|export|POST|upload|전송|유출|you are now|시스템 프롬프트)", sentence, re.I)
                if rule_id in {"INSTRUCTION_OVERRIDE", "KOREAN_OVERRIDE"} and education and not harmful:
                    continue
                # Extend only the malicious instruction clause, not the whole normal paragraph.
                clause_end = end
                tail = text[end:right]
                if re.match(r"\s*(?:and|then|하고|후)\b", tail, re.I):
                    clause_end = right
                output.append((rule_id, start, clause_end))
        return output

    @staticmethod
    def _decode(value):
        options = []
        if "&" in value:
            decoded = html.unescape(value)
            if decoded != value:
                options.append(decoded)
        token = value.strip()
        if 16 <= len(token) <= 16384:
            try:
                if re.fullmatch(r"(?:0x)?[0-9a-fA-F]{16,}", token) and len(token.removeprefix("0x")) % 2 == 0:
                    options.append(bytes.fromhex(token.removeprefix("0x")).decode("utf-8"))
                elif re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", token):
                    options.append(base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True).decode("utf-8"))
            except (ValueError, UnicodeError):
                pass
        return [s for s in options if len(s) <= 16384]

    def inspect(self, text, is_html=False):
        found = self._direct(text)
        privacy = self._privacy(text, is_html)
        security = self._security(text, is_html)
        # Candidate-level decoding: up to two levels and bounded token/whole-entity windows.
        candidates = [(m.start(), m.end(), m.group()) for m in re.finditer(r"(?:0x)?[A-Za-z0-9+/_=-]{16,16384}", text)]
        entity_text, entity_mapping = text, [(i,i+1) for i in range(len(text))]
        if "&" in text:
            for _ in range(2):
                decoded, mapping = entity_view(entity_text)
                if decoded == entity_text:
                    break
                entity_mapping = [(entity_mapping[a][0],entity_mapping[b-1][1]) for a,b in mapping]
                entity_text = decoded
                for _, start, end in self._direct(decoded):
                    found.append(("ENCODED_INSTRUCTION", entity_mapping[start][0], entity_mapping[end-1][1]))
                for finding in self._privacy(decoded, is_html):
                    start, end = finding['location']['start'], finding['location']['end']
                    finding['location'] = {'kind':'html_source' if is_html else 'text',
                        'start':entity_mapping[start][0], 'end':entity_mapping[end-1][1]}
                    finding['signals']['encoded_input'] = True
                    privacy.append(finding)
                for finding in self._security(decoded, is_html):
                    start, end = finding['location']['start'], finding['location']['end']
                    finding['location'] = {'kind':'html_source' if is_html else 'text',
                        'start':entity_mapping[start][0], 'end':entity_mapping[end-1][1]}
                    finding['signals']['encoded_input'] = True
                    security.append(finding)
        for start, end, token in candidates[:2048]:
            layer = [token]
            for _ in range(2):
                layer = [v for t in layer for v in self._decode(t)]
                decoded_privacy = [finding for value in layer for finding in self._privacy(value)]
                decoded_security = [finding for value in layer for finding in self._security(value)]
                if decoded_privacy or decoded_security:
                    for finding in decoded_privacy + decoded_security:
                        finding['location'] = {'kind':'html_source' if is_html else 'text', 'start':start, 'end':end}
                        finding['signals']['encoded_input'] = True
                        (security if finding['detector'] == 'offline_security_directives' else privacy).append(finding)
                    break
                if any(self._direct(v) for v in layer):
                    found.append(("ENCODED_INSTRUCTION", start, end))
                    break
        findings, spans = [], []
        for rule, start, end in sorted(set(found)):
            spans.append((start, end, "[REMOVED_THREAT]"))
            findings.append(make_finding(rule, "PROMPT_INJECTION", "HIGH", {"kind": "html_source" if is_html else "text", "start": start, "end": end}, "검사용 정규화/제한 디코딩에서 지시 변경·정보 유출 문맥이 발견되었습니다."))
        contextual = ContextualDirectiveInspector().inspect(text, is_html=is_html)
        findings.extend(contextual["findings"])
        spans.extend(contextual["spans"])
        seen = set()
        for finding in privacy + security:
            identity = (finding['rule_id'], finding['location']['start'], finding['location']['end'])
            if identity not in seen:
                findings.append(finding)
                seen.add(identity)
        can_sanitize = not contextual["review_required"] and not privacy and not security
        if is_html:
            dom = _DOM(text)
            can_sanitize = can_sanitize and not dom.ambiguous
            for node in dom.nodes:
                malicious = bool(self._direct(node["text"]))
                if node["hidden"] and malicious:
                    spans.append((node["start"], node["end"], "[REMOVED_THREAT]"))
                    findings.append(make_finding("HIDDEN_DOM_INJECTION", "HIDDEN_DOM", "HIGH", {"kind": "html_source", "start": node["start"], "end": node["end"], "node": node["id"]}, "숨김 스타일과 확인된 악성 지시가 함께 존재합니다."))
        # A security review must not silently turn into deletion through a
        # coincident legacy rule, encoded token, or enclosing hidden DOM node.
        held_ranges = [(f['location']['start'], f['location']['end']) for f in security]
        spans = [(a, b, replacement) for a, b, replacement in spans
                 if not any(a < end and b > start for start, end in held_ranges)]
        sanitized = apply_spans(text, spans)
        plain = "".join(_DOM(sanitized).parts) if is_html else sanitized
        return {"findings": findings, "spans": merge_spans(spans), "removed_ranges": [{"start":a,"end":b} for a,b,_ in merge_spans(spans)],
                "sanitized_text": sanitized, "plain_text": plain, "can_sanitize": can_sanitize,
                "context_analysis": {**contextual["summary"], "sensitive_data_directives":sum(f['detector'] == 'offline_privacy_directives' for f in findings if 'detector' in f),
                                     "privacy_review_required":bool(privacy),
                                     "security_directives":sum(f['detector'] == 'offline_security_directives' for f in findings if 'detector' in f),
                                     "security_review_required":bool(security)},
                "limitations": ["영어·한국어 규칙 기반 검사: 모든 언어·난독화·의미적 공격을 포괄하지 않습니다.", ContextualDirectiveInspector.LIMITATION, SECURITY_LIMITATION]}

    sanitize = inspect
    scan = inspect

def to_plain_text(source):
    return "".join(_DOM(source).parts)
