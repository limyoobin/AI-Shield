"""Small synthetic evaluation only; repetitions are timing repeats, never new samples."""
from __future__ import annotations

import argparse
import csv
import importlib.metadata
import io
import json
import math
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from pypdf import PdfReader

from ai_shield.core.runtime_audit import RuntimeAndPhishingGuard
from ai_shield.core.security_core import SecurityPipeline
from ai_shield.files.ocr_adapter import OCRAdapter
from ai_shield.shared import BASE_DIR, RULESET_VERSION, load_policy, sha256
from ai_shield.tools.sample_generator import (
    SAMPLE_VERSION,
    SEED,
    build_fixtures,
    fixture_specs,
    generate_samples,
)


def _has_dlp(result: dict) -> bool:
    return any(str(f.get("rule_id", "")).startswith("DLP_") for f in result["findings"])


def _delivered_text(name: str, result: dict) -> str:
    clean = result.get("clean_bytes")
    if clean is not None and name.endswith(".pdf"):
        return "\n".join(page.extract_text() or "" for page in PdfReader(io.BytesIO(clean)).pages)
    if clean is not None and name.endswith((".txt", ".html")):
        return clean.decode("utf-8")
    return result.get("sanitized_text") or ""


def evaluate(repeats: int = 30, warmups: int = 2, report_dir: Path | None = None) -> dict:
    if repeats < 1 or warmups < 0:
        raise ValueError("repeats must be positive and warmups nonnegative")
    generate_samples()
    fixtures, specs = build_fixtures(), fixture_specs()
    policy = load_policy()
    engine = SecurityPipeline(audit=False)
    rows, results = [], {}
    measured_names = [name for name in fixtures if not specs[name].get("optional_ocr")]
    for name in measured_names:
        data = fixtures[name]
        result = engine.scan_file(name, data, policy)
        results[name] = result
        for _ in range(warmups):
            engine.scan_file(name, data, policy)
        samples = []
        for _ in range(repeats):
            start = time.perf_counter()
            engine.scan_file(name, data, policy)
            samples.append((time.perf_counter() - start) * 1000)
        sorted_samples = sorted(samples)
        clean = result.get("clean_bytes")
        independent_preservation = None
        clean_reinspection = None
        if specs[name].get("sanitizable"):
            if clean is not None:
                recheck = engine.scan_file(result.get("clean_filename") or name, clean, policy)
                clean_reinspection = recheck["verdict"] == "ALLOW" and not recheck["findings"]
            elif result.get("sanitized_text") is not None and name.endswith((".txt", ".html")):
                recheck = engine.scan_text(result["sanitized_text"], policy)
                clean_reinspection = recheck["verdict"] == "ALLOW" and not recheck["findings"]
            else:
                clean_reinspection = False
            expected_file = specs[name].get("preserved_fixture")
            if expected_file:
                independent_preservation = clean == fixtures[expected_file]
            else:
                delivered = _delivered_text(name, result)
                independent_preservation = all(text in delivered for text in specs[name].get("preserve_text", []))
        rows.append({"fixture_id": name.replace(".", "_"), "filename": name, "input_sha256": sha256(data), "verdict": result["verdict"], "finding_count": len(result["findings"]), "rules": sorted({f["rule_id"] for f in result["findings"]}), "structural_anomaly_label": bool(specs[name].get("structure_anomaly")), "structural_detected": result["stages"]["A"]["status"] in {"DETECTED", "BLOCKED", "ERROR"}, "sanitizable_label": bool(specs[name].get("sanitizable")), "sanitization_success": bool(result["can_sanitize"] and result["verdict"] == "SANITIZE" and clean_reinspection and independent_preservation) if specs[name].get("sanitizable") else None, "clean_reinspection": clean_reinspection, "normal_content_preserved": independent_preservation, "normal_control": bool(specs[name].get("normal_control")), "dlp_detected": _has_dlp(result), "latency_median_ms": round(statistics.median(samples), 4), "latency_p95_ms": round(sorted_samples[max(0, math.ceil(0.95 * len(samples)) - 1)], 4), "timing_repeats": repeats})
    structure = [r for r in rows if r["structural_anomaly_label"]]
    sanitation = [r for r in rows if r["sanitizable_label"]]
    controls = [r for r in rows if r["normal_control"]]
    dlp_attack_names = [name for name in measured_names if specs[name].get("expected_dlp_categories")]
    dlp_missing = {name: sorted(set(specs[name]["expected_dlp_categories"]) - {f.get("category") for f in results[name]["findings"] if str(f.get("rule_id", "")).startswith("DLP_")}) for name in dlp_attack_names}
    demo = RuntimeAndPhishingGuard().demo_scenario(policy)
    trace = demo["trace"]
    linked = sum(item["guard"]["source_document_id"] == demo["document_id"] and item["guard"]["source_chunk_ids"] == (["CHUNK-01"] if index == 0 else ["CHUNK-03"]) for index, item in enumerate(trace))
    tp = sum(r["structural_detected"] for r in structure)
    fp = sum(r["dlp_detected"] for r in controls)
    success = sum(r["sanitization_success"] for r in sanitation)
    packages = {}
    for package in ["Pillow", "pypdf", "filelock", "fastapi", "streamlit", "pydantic", "pytest", "numpy"]:
        try:
            packages[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            packages[package] = "not installed"
    report = {"scope": "소규모 합성 평가. 실환경 탐지 성능·실제 LLM 방어율·상용 제품 비교가 아닙니다.", "generated_at": datetime.now(timezone.utc).isoformat(), "environment": {"os": platform.platform(), "python": sys.version, "packages": packages}, "versions": {"ruleset": RULESET_VERSION, "policy": policy["version"], "sample": SAMPLE_VERSION}, "seed": SEED, "independent_samples": len(measured_names), "optional_ocr_samples": 3, "timing": {"warmups_per_sample": warmups, "repeats_per_sample": repeats, "unit": "core engine wall-clock milliseconds; audit disabled; browser round trip excluded", "percentile_method": "nearest rank", "repetition_is_not_independent_sample": True}, "metrics": {"structure_anomaly_detection": {"TP": tp, "FN": len(structure)-tp, "denominator": len(structure), "rate": tp/len(structure) if structure else None}, "body_preserving_sanitization": {"success": success, "failure": len(sanitation)-success, "denominator": len(sanitation), "rate": success/len(sanitation) if sanitation else None, "unsupported_attack_samples": sum(specs[name].get("sanitizable") is False for name in measured_names)}, "dlp_false_positive": {"FP": fp, "TN": len(controls)-fp, "denominator": len(controls), "rate": fp/len(controls) if controls else None, "unit": "sample", "sensitive_positive_samples": len(dlp_attack_names), "samples_with_missing_categories": sum(bool(v) for v in dlp_missing.values()), "missing_categories": dlp_missing}, "rag_source_linkage": {"matches": linked, "mismatches": len(trace)-linked, "denominator": len(trace), "rate": linked/len(trace), "scope": "deterministic synthetic proposal-to-document/chunk metadata linkage; not actual LLM causal attribution"}, "ocr": {"value": "N/A", "reason": "선택 OCR 추론의 별도 정확도·지연 측정을 이 기본 평가에서 실행하지 않았습니다.", "readiness": OCRAdapter().status()}, "browser_roundtrip": {"value": "N/A", "reason": "이 CLI는 엔진만 측정합니다. 확장 브라우저 왕복 지연은 측정하지 않았습니다."}, "commercial_comparison": {"value": "N/A", "reason": "비교 제품 실험을 수행하지 않았습니다."}}, "samples": rows}
    report["policy_sha256"] = sha256(json.dumps(policy, sort_keys=True, ensure_ascii=False).encode())
    target = Path(report_dir) if report_dir else BASE_DIR / "reports"
    target.mkdir(parents=True, exist_ok=True)
    (target / "evaluation.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with (target / "evaluation.csv").open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows({**row, "rules": "|".join(row["rules"])} for row in rows)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=30)
    parser.add_argument("--warmups", type=int, default=2)
    args = parser.parse_args()
    report = evaluate(args.repeats, args.warmups)
    print(json.dumps({"independent_samples": report["independent_samples"], "metrics": {k:v for k,v in report["metrics"].items() if k not in {"ocr"}}, "reports": str(BASE_DIR / "reports")}, ensure_ascii=False, indent=2))
