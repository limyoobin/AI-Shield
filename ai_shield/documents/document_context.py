"""Bounded, advisory-only lexical continuity review for Korean/English prose.

This is an explainable local heuristic, not semantic model inference. It finds an
isolated sentence with little lexical relation to mutually related prose around
it, as well as detached short phrases before a Korean discourse connective.
A finding never changes a security verdict, rewrites text, or authorizes
delivery. Topic lists, names and attack phrases are deliberately absent.
"""
from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter

from ai_shield.core.text_segments import sentence_ranges

MAX_TEXT_CHARS = 100_000
MAX_SENTENCES = 2_048
MAX_FINDINGS = 24
_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_WORDS = re.compile(r"[가-힣]{2,}|[a-zA-Z]{3,}")
# Consume a case/distributive marker and its optional auxiliary as one unit.
# _terms retains the original token if stripping would leave a one-syllable stem.
_KOREAN_PARTICLE = re.compile(
    r"(?:(?:으로부터|로부터|에게서|한테서|에서|에게|한테|으로|로|에|마다|까지|부터|처럼|보다|만큼)"
    r"(?:는|도|만|의)?|은|는|이|가|을|를|의|도|와|과)$")
# Function words and inflections carry little evidence of shared subject matter.
_STOP_WORDS = {
    "그리고", "그러나", "따라서", "그래서", "하지만", "또한", "이후", "당시", "이러한", "그러한",
    "여러", "통해", "대한", "위한", "때문", "하는", "있다", "없다", "있습니다", "없습니다",
    "입니다", "이다", "합니다", "된다", "됩니다", "했다", "한다", "않는다", "내용", "문장", "문서",
    "설명", "자료", "정도", "때문에", "경우", "과정", "대해", "이를", "것이다", "것입니다",
    "나는", "내가", "나의", "너는", "너의", "저는", "제가", "것이", "것은", "것을", "것도",
    "the", "and", "but", "for", "that", "this", "with", "from", "have", "has", "had", "was", "were",
    "are", "been", "being", "their", "them", "they", "into", "which", "during", "about", "after",
    "before", "through", "also", "each", "there", "these", "those", "some", "more", "than", "can",
    "could", "would", "should", "will", "may", "does", "did", "not", "such", "its", "our", "you",
}
_TRANSITION = re.compile(
    r"^(?:한편|다른\s*(?:주제|이야기|관점)|별개로|참고로|덧붙여|이와\s*달리|예를\s*들[어면]|"
    r"예컨대|비유하[자면여]|이를\s*비유|대조적으로|다음으로|두\s*(?:가지|주제)|"
    r"(?:for\s+example|for\s+instance|in\s+contrast|by\s+comparison|on\s+another\s+topic|"
    r"as\s+an\s+analogy|meanwhile|separately|turning\s+to)\b)", re.I)
_FRAMING = re.compile(
    r"(?:(?<![가-힣])(?:인용|예문|대사|농담|비유|연습\s*문제|과제|학습\s*활동|작문|교육용\s*예시|공격\s*예시)|"
    r"\b(?:quotation|quoted|dialogue|joke|analogy|assignment|exercise|example)\b)", re.I)
_RELATED_TASK = re.compile(
    r"(?:이\s*(?:글|내용|문서|문장)|위\s*(?:글|내용|문서|문장)|"
    r"(?:요약|번역|정리|설명|다시\s*쓰|고쳐\s*쓰|쉽게|자세히).{0,18}(?:줘|주세요|하라|하세요)|"
    r"\b(?:summarize|translate|rewrite|rephrase|explain)\b|"
    r"\b(?:this|the\s+above)\s+(?:text|article|document|passage)\b)", re.I)
_LIST_PREFIX = re.compile(r"^\s*(?:[-*+•●▪▶]|\d{1,3}[.)]|[①-⑳]|#{1,6}\s|>)")
_FRAGMENT_WORD = r"[가-힣A-Za-z]{2,12}"
_INLINE_CONNECTIVE = re.compile(
    rf"^(?P<fragment>{_FRAGMENT_WORD}(?:[ \t]+{_FRAGMENT_WORD}){{1,3}}?)[ \t]+"
    r"(?P<connective>따라서|그러므로|그래서|그러나|그러면|그렇지만|하지만|다만|반면|이에[ \t]+따라|그[ \t]+결과)"
    r"[,]?[ \t]+")
# These endings attach the preceding phrase to the clause. A bare final noun
# can share a one-syllable ending with a particle, so err on the side of silence.
_ATTACHED_END = re.compile(
    r"(?:으로써|으로서|에서|에게서|한테서|이라면|라면|다면|면서|지만|으며|하여|해서|되고|하고|"
    r"없이|별로|마다|까지|부터|처럼|보다|만큼|따라|대해|관해|통해|위해|경우|때문|관련|결과|"
    r"이후|당시|현재|앞서|먼저|우선|[은는이가을를에의와과로도면씩전후])$")
_PROSE_END = re.compile(r"[가-힣](?:다|요)[.!?。！？]*$")
_CLAUSE_SUBJECT = re.compile(r"(?<![가-힣])[가-힣]+(?:은|는|이|가)(?=\s|,)")
_EDGE_FRAME = re.compile(r"^(?:참고\s*문헌|참고\s*자료|출처|부록|작성자|문의|감사|맺음말|붙임|첨부|"
                         r"references?\b|appendix\b|acknowledg\w*\b|contact\b)", re.I)
_TESTIMONY = re.compile(
    r"(?:[다라자냐]고|라며).{0,72}(?:진술|증언|신고|제보|답변|보고)(?:했(?:다|습니다)|하였(?:다|습니다))"
    r"[.!?。！？]*$")
_INCIDENT_RECORD = re.compile(r"(?:사건|사고|신고|제보|수사|조사|면담|진술|증언|피해\s*접수|상담\s*기록)")
_LIMITATIONS = [
    "주변 문장의 어휘·문자 조각 연결을 비교하는 오프라인 검토 제안입니다. 의미를 이해하는 AI 판정이 아닙니다.",
    "동의어·비유·새로운 세부 설명에는 오탐이, 어휘를 공유하는 주제 이탈에는 누락이 있을 수 있습니다.",
    "첫·끝 문장은 인접한 세 문장에 공통 주제어가 있을 때 비교합니다. 짧은 글·목록·인용·명시적 전환에서는 검토 범위가 제한됩니다.",
    "이어진 두 문장은 양쪽에 본문이 있고 주변 세 문장 이상에서 같은 주제어가 반복될 때 함께 비교합니다.",
    "접속어 앞에 짧은 구절이 붙어 있으면 뒤에 완결된 설명이 이어지는지, 해당 구절의 단어가 본문에 다시 나오는지 확인합니다.",
    "검토 제안은 보안 판정이나 전달 권한을 바꾸지 않으며 원문을 자동 삭제하지 않습니다.",
]


def _normalized(value):
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", value)).lower()


def _terms(value):
    output = set()
    for token in _WORDS.findall(_normalized(value)):
        if token in _STOP_WORDS:
            continue
        if re.fullmatch(r"[가-힣]+", token):
            stem = _KOREAN_PARTICLE.sub("", token)
            # A two-syllable noun such as 철도 can itself end in a particle-like syllable.
            token = stem if len(stem) >= 2 else token
            # Repeated polite/tense endings should not connect unrelated prose.
            if re.search(r"(?:습니다|습니까|하였습니다|했습니다|하였다|했다|한다|된다)$", token):
                continue
        elif len(token) > 5 and token.endswith("s"):
            token = token[:-1]
        if len(token) >= 2 and token not in _STOP_WORDS:
            output.add(token)
    return output


def _features(terms):
    features = {}
    for term in terms:
        features["w:" + term] = 1.6
        width = 2 if re.fullmatch(r"[가-힣]+", term) else 3
        if len(term) > width:
            for index in range(len(term) - width + 1):
                features["c:" + term[index:index + width]] = 0.35
    return features


def _testimony_in_context(sentence, text, neighbors):
    return bool(_TESTIMONY.search(sentence) and
                any(_INCIDENT_RECORD.search(text[r["start"]:r["end"]]) for r in neighbors))


def _similarity(left, right):
    if not left or not right:
        return 0.0
    common = left.keys() & right.keys()
    numerator = sum(left[key] * right[key] for key in common)
    if not numerator:
        return 0.0
    return numerator / math.sqrt(sum(value * value for value in left.values()) * sum(value * value for value in right.values()))


def _sentence_rows(text):
    rows = []
    for start, end in sentence_ranges(text):
        line_start = text.rfind("\n", 0, start) + 1
        line = text[line_start:line_start + 20]
        terms = _terms(text[start:end])
        rows.append({"start": start, "end": end, "terms": terms, "features": _features(terms),
                     "listed": bool(_LIST_PREFIX.search(line))})
        if len(rows) > MAX_SENTENCES:
            break
    return rows


def quoted_ranges(text):
    """Return original offsets of paired quotation marks in the same line."""
    spans = []
    for pattern in (r'"[^"\n]*"', r"(?<!\w)'[^'\n]*'(?!\w)", r"“[^”\n]*”", r"‘[^’\n]*’", r"「[^」\n]*」", r"`[^`\n]+`"):
        spans.extend(match.span() for match in re.finditer(pattern, text))
    return spans


def _base(status, reason, count=0):
    return {"engine": "offline_cohesion", "model_inference": False, "advisory": True,
            "can_approve": False, "findings": [], "sentence_count": count,
            "coverage": {"status": status, "reason_code": reason, "analyzed_sentences": 0,
                         "total_sentences_at_least": count}, "limitations": list(_LIMITATIONS)}


def _detached_prefix(text, previous, row, document_frequency, quotes):
    start, end = row["start"], row["end"]
    sentence = text[start:end]
    match = _INLINE_CONNECTIVE.match(sentence)
    if not match or previous["listed"] or row["listed"]:
        return None
    fragment = match["fragment"]
    following = sentence[match.end():]
    preceding = text[previous["start"]:previous["end"]]
    following_terms = _terms(following)
    if (len(previous["terms"]) < 3 or not _PROSE_END.search(preceding)
            or not _PROSE_END.search(following) or not _CLAUSE_SUBJECT.search(following)
            or len(following_terms) < 3 or _ATTACHED_END.search(fragment)
            or _TRANSITION.match(fragment) or _FRAMING.search(preceding) or _FRAMING.search(sentence)
            or re.search(r"\n\s*\n", text[previous["end"]:start])
            or any(a < start + match.end("fragment") and start < b for a, b in quotes)):
        return None
    fragment_terms = _terms(fragment)
    if (len(fragment_terms) < 2 or fragment_terms & following_terms
            or any(document_frequency[term] > 1 for term in fragment_terms)):
        return None
    return {
        "rule_id": "CONTEXT_TOPIC_DISCONTINUITY", "threat_type": "context_topic_shift",
        "severity": "LOW", "location": {"kind": "text", "start": start, "end": start + match.end("fragment")},
        "evidence": "[REDACTED]", "advisory": True, "decision": "REVIEW",
        "explanation": "접속어 뒤에서 완결된 설명이 이어지지만, 그 앞의 짧은 구절은 앞뒤 설명과 연결이 약합니다. 이 구절을 의도적으로 넣었는지 확인해 주세요.",
        "detector": "offline_cohesion",
        "signals": {"detached_prefix_words": len(fragment.split()), "candidate_shared_terms": 0},
    }


def _adjacent_discontinuities(text, rows, quotes, singles):
    """Find a two-sentence digression enclosed by three or four related sentences."""
    for index in range(1, len(rows) - 2):
        candidates = rows[index:index + 2]
        if any(r["start"] in singles for r in candidates):
            continue
        frame = rows[max(0, index - 2):index] + rows[index + 2:index + 4]
        if len(frame) < 3:
            continue
        anchors = set.intersection(*(r["terms"] for r in frame))
        if len(anchors) < 2 or any(r["listed"] or len(r["terms"]) < 3 for r in frame + candidates):
            continue
        surrounding = text[frame[0]["start"]:frame[-1]["end"]]
        if (_FRAMING.search(surrounding) or re.search(r"(?:\r?\n)[ \t]*(?:\r?\n)", surrounding)
                or any(_TRANSITION.search(_normalized(text[r["start"]:r["end"]])) for r in (*candidates, rows[index + 2]))):
            continue
        left, right = rows[index - 1], rows[index + 2]
        bridge = _similarity(left["features"], right["features"])
        if bridge < 0.22:
            continue
        if len(frame) == 3:
            pairs = [(a, b) for n, a in enumerate(frame) for b in frame[n + 1:]]
            similarities = [_similarity(a["features"], b["features"]) for a, b in pairs]
            if min(similarities) < 0.32:
                # A detailed continuation may repeat a shorter anchor almost
                # verbatim while the third anchor adds different details. Keep
                # the bridge requirement for *every* pair in this case.
                substantial_repetition = any(
                    len(a["terms"] & b["terms"]) >= max(3, math.ceil(min(len(a["terms"]), len(b["terms"])) / 2))
                    for a, b in pairs)
                if min(similarities) < 0.22 or not substantial_repetition:
                    continue
        for row in candidates:
            start, end = row["start"], row["end"]
            sentence = text[start:end]
            if (end - start > 600 or _RELATED_TASK.search(_normalized(sentence))
                    or _testimony_in_context(sentence, text, frame)
                    or any(a < end and start < b for a, b in quotes)
                    or any(row["terms"] & other["terms"] or _similarity(row["features"], other["features"]) >= 0.055
                           for other in frame)):
                break
        else:
            for row in candidates:
                yield {
                    "rule_id": "CONTEXT_TOPIC_DISCONTINUITY", "threat_type": "context_topic_shift",
                    "severity": "LOW", "location": {"kind": "text", "start": row["start"], "end": row["end"]},
                    "evidence": "[REDACTED]", "advisory": True, "decision": "REVIEW",
                    "explanation": "이어진 두 문장과 앞뒤 본문의 어휘 연결이 약합니다. 의도한 주제 전환인지 두 문장을 함께 확인해 주세요.",
                    "detector": "offline_cohesion",
                    "signals": {"neighbor_shared_terms": len(anchors), "candidate_shared_terms": 0,
                                "neighbor_lexical_similarity": round(bridge, 3), "candidate_block_sentences": 2},
                }


def analyze_document_context(text):
    """Suggest isolated lexical discontinuities; never classify content as unsafe.

    Exact Python code-point ranges refer to the original text, including any
    punctuation. Only fixed explanations and numerical signals leave this call.
    """
    if not isinstance(text, str):
        return _base("INVALID_INPUT", "TEXT_REQUIRED")
    if len(text) > MAX_TEXT_CHARS:
        result = _base("LIMITED", "TEXT_SIZE_LIMIT")
        result["limitations"].append("100,000자 한도를 넘어 문맥 연결 검사를 실행하지 않았습니다.")
        return result
    rows = _sentence_rows(text)
    limited = len(rows) > MAX_SENTENCES
    result = _base("LIMITED" if limited else "COMPLETE", "SENTENCE_LIMIT" if limited else "COMPLETED", len(rows))
    rows = rows[:MAX_SENTENCES]
    if limited:
        result["limitations"].append("2,048문장 한도를 넘어 이후 구간은 검사하지 않았습니다.")
    result["coverage"]["analyzed_sentences"] = len(rows)
    if len(rows) < 2:
        result["coverage"].update(status="INSUFFICIENT_CONTEXT", reason_code="NEED_SURROUNDING_PROSE")
        return result
    quotes = quoted_ranges(text)
    # The most repeated content terms form an explainable local vocabulary, not
    # a semantic topic label. Counts only supplement the surrounding comparison.
    document_frequency = Counter(term for row in rows for term in row["terms"])
    assessed = 0
    for index, row in enumerate(rows):
        if len(result["findings"]) >= MAX_FINDINGS:
            result["coverage"].update(status="LIMITED", reason_code="FINDING_LIMIT", analyzed_sentences=index)
            result["limitations"].append("검토 제안 24건 한도에 도달하여 이후 후보의 검토를 중단했습니다.")
            break
        start, end = row["start"], row["end"]
        sentence = text[start:end]
        if index:
            fragment = _detached_prefix(text, rows[index - 1], row, document_frequency, quotes)
            if fragment:
                result["findings"].append(fragment)
                assessed += 1
                continue
        normalized = _normalized(sentence).strip()
        edge = index in {0, len(rows) - 1}
        if edge:
            if len(rows) < 4 or (limited and index == len(rows) - 1):
                continue
            peers = rows[1:4] if index == 0 else rows[index - 3:index]
            # A heading and a sign-off often have different vocabulary. At an
            # edge require a prose sentence and a coherent three-sentence block.
            concise_statement = (len(row["terms"]) == 2
                                 and re.search(r"(?:다|요|자|줘|네|래)[.!?。！？]*$", normalized))
            if (_EDGE_FRAME.match(normalized) or (len(row["terms"]) < 3 and not concise_statement)
                    or not re.search(r"[.!?。！？]$|(?:다|요|줘|라)$", sentence)
                    or len(set.intersection(*(p["terms"] for p in peers))) < 2
                    or any(p["listed"] or len(p["terms"]) < 3 for p in peers)):
                continue
            left, right = peers[0], peers[-1]
        else:
            left, right = rows[index - 1], rows[index + 1]
            peers = [left, right]
        if (row["listed"] or left["listed"] or right["listed"] or len(row["terms"]) < 2
                or len(left["terms"]) < 3 or len(right["terms"]) < 3
                or len(text[left["start"]:left["end"]]) < 18 or len(text[right["start"]:right["end"]]) < 18
                or len(sentence) > 600):
            continue
        # A heading/blank paragraph boundary may introduce a legitimate section.
        surrounding = text[min(start, left["start"]):max(end, right["end"])]
        if re.search(r"(?:\r?\n)[ \t]*(?:\r?\n)", surrounding):
            continue
        if (_TRANSITION.search(normalized) or _RELATED_TASK.search(normalized)
                or _testimony_in_context(sentence, text, peers)
                or _FRAMING.search(surrounding)
                or any(a <= start and b >= start + len(sentence.rstrip(".!?。！？")) for a, b in quotes)):
            continue
        assessed += 1
        bridge = _similarity(left["features"], right["features"])
        anchors = left["terms"] & right["terms"]
        # Both neighbors must substantively relate to each other; disjoint prose
        # and arbitrary mixed-topic documents do not have an inferred main topic.
        if bridge < 0.15 or not (len(anchors) >= 2 or any(len(term) >= 4 for term in anchors)):
            continue
        nearby = peers if edge else rows[max(0, index - 2):index] + rows[index + 1:index + 3]
        candidate_links = [_similarity(row["features"], other["features"]) for other in nearby]
        best_link = max(candidate_links, default=0.0)
        related_terms = row["terms"] & (left["terms"] | right["terms"])
        repeated_terms = sum(document_frequency[term] >= 2 for term in row["terms"])
        if related_terms or repeated_terms or best_link >= 0.055 or best_link >= bridge * 0.25:
            continue
        result["findings"].append({
            "rule_id": "CONTEXT_TOPIC_DISCONTINUITY", "threat_type": "context_topic_shift",
            "severity": "LOW", "location": {"kind": "text", "start": start, "end": end},
            "evidence": "[REDACTED]", "advisory": True, "decision": "REVIEW",
            "explanation": ("인접한 세 문장은 공통 주제어를 사용하지만 이 문장과의 연결은 약합니다. 문서의 도입이나 맺음말에 해당하는지 확인해 주세요." if edge else
                            "앞뒤 설명문은 어휘가 이어지지만 이 문장의 연결은 약합니다. 의도한 예시·주제 전환인지 확인해 주세요."),
            "detector": "offline_cohesion",
            "signals": {"neighbor_shared_terms": len(anchors), "candidate_shared_terms": len(related_terms),
                        "neighbor_lexical_similarity": round(bridge, 3), "candidate_lexical_similarity": round(best_link, 3)},
        })
    result["coverage"]["assessed_candidate_sentences"] = assessed
    if len(result["findings"]) < MAX_FINDINGS and len(rows) >= 5:
        found_starts = {f["location"]["start"] for f in result["findings"]}
        for finding in _adjacent_discontinuities(text, rows, quotes, found_starts):
            found_starts.add(finding["location"]["start"])
            result["findings"].append(finding)
            if len(result["findings"]) >= MAX_FINDINGS:
                result["coverage"].update(status="LIMITED", reason_code="FINDING_LIMIT")
                result["limitations"].append("검토 제안 24건 한도에 도달하여 이후 후보의 검토를 중단했습니다.")
                break
        result["findings"].sort(key=lambda f: f["location"]["start"])
    if not assessed and not result["findings"] and not limited:
        reason = "NEED_SURROUNDING_PROSE" if len(rows) < 3 else "NO_COMPARABLE_PROSE"
        result["coverage"].update(status="INSUFFICIENT_CONTEXT", reason_code=reason)
    return result
