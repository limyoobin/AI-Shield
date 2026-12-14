"""Short, masked excerpts for the local upload screen only."""
from ai_shield.core.content_security import DLPMasker


def excerpt_findings(text, findings):
    # Match sensitive spans on the full text before clipping: a credential can
    # cross the beginning or end of an otherwise harmless-looking candidate.
    sensitive = [(a, b) for a, b, _ in DLPMasker().inspect(text)["spans"]]
    if any(f.get("rule_id") == "WORD_HIDDEN_TEXT" or f.get("location", {}).get("word_hidden") is True for f in findings):
        from ai_shield.watch.download_evidence import _private_ranges
        sensitive.extend(_private_ranges(text))
    previews = []
    for item in findings:
        pos = item.get("location", {})
        a, b = pos.get("start"), pos.get("end")
        if pos.get("kind") != "text" or not (type(a) is int and type(b) is int and 0 <= a < b <= len(text)):
            continue
        if item.get("threat_type") == "DLP":
            if pos.get("word_hidden") is True:
                from ai_shield.watch.download_evidence import hidden_private_quote
                excerpt = hidden_private_quote(text, a, b, sensitive)
                if excerpt:
                    previews.append({"rule": item["rule_id"], "start": a, "end": b, "excerpt": excerpt})
            if len(previews) == 8:
                break
            continue
        end = min(b, a + 140)
        excerpt = list(text[a:end])
        for left, right in sensitive:
            begin, stop = max(a, left), min(end, right)
            if begin < stop:
                excerpt[begin-a:stop-a] = "＊" * (stop - begin)
        previews.append({"rule": item.get("rule_id"), "start": a, "end": b,
                         "excerpt": "".join(excerpt) + ("…" if end < b else "")})
        if len(previews) == 8:
            break
    return previews
