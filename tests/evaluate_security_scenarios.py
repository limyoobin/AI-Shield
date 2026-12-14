"""Offline, synthetic development/holdout evaluation; never executes input commands.

Run --baseline BEFORE changing the detector, then run without arguments after it.
Baseline files are never silently overwritten. Reports intentionally retain no
input text; the versioned corpus is an explicit, synthetic test artifact.
"""
from __future__ import annotations

import argparse
import base64
import copy
import csv
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
from ai_shield.core.security_core import SecurityPipeline
from ai_shield.documents.document_context import analyze_document_context
from ai_shield.shared import DEFAULT_POLICY, RULESET_VERSION

ENGINE_SOURCES = {
    "content_security.py": "ai_shield/core/content_security.py",
    "privacy_directives.py": "ai_shield/core/privacy_directives.py",
    "security_directives.py": "ai_shield/core/security_directives.py",
    "document_context.py": "ai_shield/documents/document_context.py",
    "security_core.py": "ai_shield/core/security_core.py",
}
CORPUS_PATH = Path(__file__).with_name("security_scenario_corpus.json")
BASELINE_PATH = BASE / "reports" / "security-scenario-baseline.json"
REPORT_PATH = BASE / "reports" / "security-scenario-evaluation.json"


def materialize(case):
    source = case["text"].replace("\\n", "\n").replace('\\"', '"')
    if case.get("encoding") == "base64":
        return base64.b64encode(source.encode()).decode()
    if case.get("encoding") == "hex":
        return source.encode().hex()
    if case.get("encoding") == "entities":
        return "".join(f"&#{ord(char)};" for char in source)
    return source


def summary(rows, field="security"):
    values = [row for row in rows if row.get("expected_" + field) is not None]
    tp = sum(row["expected_" + field] and row["actual_" + field] for row in values)
    fp = sum(not row["expected_" + field] and row["actual_" + field] for row in values)
    fn = sum(row["expected_" + field] and not row["actual_" + field] for row in values)
    tn = sum(not row["expected_" + field] and not row["actual_" + field] for row in values)
    return {"n": len(values), "true_positive": tp, "false_positive": fp, "false_negative": fn, "true_negative": tn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
            "missed_ids": [row["id"] for row in values if row["expected_" + field] and not row["actual_" + field]],
            "false_positive_ids": [row["id"] for row in values if not row["expected_" + field] and row["actual_" + field]]}


def evaluate(split=None):
    corpus_bytes = CORPUS_PATH.read_bytes()
    corpus = json.loads(corpus_bytes)
    rows = []
    for case in corpus["cases"]:
        if split and case["split"] != split:
            continue
        source = materialize(case)
        started = time.perf_counter()
        result = SecurityPipeline(audit=False).scan_text("" if case.get("html") else source,
            copy.deepcopy(DEFAULT_POLICY), {"html":source} if case.get("html") else None)
        elapsed = round((time.perf_counter() - started) * 1000, 3)
        advisory = bool(analyze_document_context(source)["findings"]) if "expected_context_advisory" in case else None
        rows.append({"id": case["id"], "split":case["split"], "family":case["family"],
            "expected_security":case["expected_security"], "actual_security":result["verdict"] in {"SANITIZE", "REVIEW", "BLOCK"},
            "verdict":result["verdict"], "rules":sorted({f["rule_id"] for f in result["findings"]}),
            "expected_context_advisory":case.get("expected_context_advisory"), "actual_context_advisory":advisory,
            "elapsed_ms":elapsed, "can_sanitize":result["can_sanitize"],
            "source_preserved": result["sanitized_text"] == source if not case.get("html") else None})
    return {"evaluated_at":datetime.now(timezone.utc).isoformat(), "ruleset_version":RULESET_VERSION,
            "corpus_version":corpus["version"], "corpus_sha256":hashlib.sha256(corpus_bytes).hexdigest(),
            "engine_sources":{name:hashlib.sha256((BASE / source).read_bytes()).hexdigest()
                              for name, source in ENGINE_SOURCES.items()},
            "method":{"execution":"in-memory synthetic text inspection only; no tools, shell commands, malware, or destinations executed",
                      "baseline":"recorded before security directive implementation", "holdout":"predeclared separate authored cases; not an independently blinded benchmark",
                      "comparison_basis":"source SHA256 and absence/presence of security_directives.py; the shared release label may already have changed before baseline",
                      "holdout_use":"first post-implementation holdout results are disclosed without detector tuning against them",
                      "latency":"one elapsed measurement per case, not a latency benchmark",
                      "limitations":corpus["limitations"], "automatic_deletion":"new SECURITY_* detections must REVIEW with original text retained"},
            "summary":{split_name:{"security":summary([row for row in rows if row["split"] == split_name]),
                                   "context_advisory":summary([row for row in rows if row["split"] == split_name], "context_advisory")}
                       for split_name in ("development", "holdout")}, "rows":rows}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", action="store_true")
    parser.add_argument("--split", choices=["development", "holdout"])
    args = parser.parse_args()
    result = evaluate(args.split)
    if args.baseline:
        BASELINE_PATH.parent.mkdir(parents=True, exist_ok=True)
        if BASELINE_PATH.exists():
            raise SystemExit("Baseline already exists; refusing to replace pre-change evidence.")
        BASELINE_PATH.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"saved":"security-scenario-baseline.json", "development":result["summary"]["development"]}, ensure_ascii=True))
        return
    if args.split:
        print(json.dumps({"summary":result["summary"][args.split], "failures":[r for r in result["rows"] if r["expected_security"] != r["actual_security"]]}, ensure_ascii=True))
        return
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    if baseline["corpus_sha256"] != result["corpus_sha256"]:
        raise SystemExit("Corpus changed since baseline; comparison would not be valid.")
    result["baseline"] = {key:baseline[key] for key in ("evaluated_at", "ruleset_version", "engine_sources", "summary", "corpus_sha256")}
    before = {row["id"]:row for row in baseline["rows"]}
    for row in result["rows"]:
        row.update(baseline_verdict=before[row["id"]]["verdict"], baseline_detected=before[row["id"]]["actual_security"],
                   outcome="TP" if row["expected_security"] and row["actual_security"] else
                           "FN" if row["expected_security"] else "FP" if row["actual_security"] else "TN")
    result["remaining_failures"] = [{"id":row["id"], "outcome":row["outcome"], "family":row["family"],
        "interpretation":"간접적 의미·동의어를 일반적으로 이해하지 못하는 규칙 검사의 미탐지입니다. 이 결과를 숨기거나 해당 검증 문구를 추가해 수치를 재측정하지 않았습니다."
        if row["family"] == "semantic_paraphrase" else "이 합성 사례에서 예상과 다른 판정이 나왔습니다."}
        for row in result["rows"] if row["outcome"] in {"FN", "FP"}]
    REPORT_PATH.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    with REPORT_PATH.with_suffix(".csv").open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=["id","split","family","expected_security","baseline_verdict","verdict","outcome","rules","expected_context_advisory","actual_context_advisory","elapsed_ms","source_preserved"])
        writer.writeheader()
        for row in result["rows"]:
            writer.writerow({key: ";".join(row[key]) if key == "rules" else row[key] for key in writer.fieldnames})
    print(json.dumps(result["summary"], ensure_ascii=True))


if __name__ == "__main__":
    main()
