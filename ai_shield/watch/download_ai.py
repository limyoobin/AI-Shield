"""Explicitly opt-in, local-only assistance for completed download inspections."""
import asyncio
from collections import Counter

from ai_shield.chat import local_ai, report_assistant
from ai_shield.core.content_security import DLPMasker


def summarize_scan(scan):
    """Project a scan to a verdict and fixed category counts before retaining it."""
    verdict = scan.get("verdict")
    counts = Counter()
    for finding in scan.get("findings", []):
        if isinstance(finding, dict):
            counts[report_assistant._category(finding, finding.get("advisory") is True)] += 1
    return {"verdict": verdict if verdict in report_assistant._VERDICTS else "ERROR",
            "categories": dict(counts)}


def _status(state, reason):
    return {"state": state, "message": local_ai._MESSAGES.get(reason, local_ai._MESSAGES["AI_BAD_RESPONSE"])}


def explain_scan(summary, model, *, enabled=False):
    """Explain only allowlisted metadata with the same local transport as report Q&A."""
    if enabled is not True:
        return _status("disabled", "AI_DISABLED")
    if not local_ai._valid_model_name(model):
        return _status("error", "AI_MODEL_INVALID")
    verdict = summary.get("verdict") if isinstance(summary, dict) else None
    counts = summary.get("categories") if isinstance(summary, dict) else None
    if (not isinstance(verdict, str) or verdict not in report_assistant._VERDICTS
            or not isinstance(counts, dict) or len(counts) > len(report_assistant._CATEGORIES)
            or any(key not in report_assistant._CATEGORIES or type(n) is not int
                   or not 1 <= n <= 1_000_000 for key, n in counts.items())):
        return {"state": "error", "message": "검사 요약의 판정이나 분류를 확인할 수 없어요."}

    # Only these reconstructed, fixed-vocabulary fields may enter the prompt.
    categories = {report_assistant._CATEGORIES[key][0]: n for key, n in counts.items()}
    report = {"summary": report_assistant._VERDICTS[verdict],
              "coverage": ["자동 정적 검사에서 보고한 분류별 건수"],
              "evidence": [{"id": "E00", "verdict": verdict, "counts": categories}]}
    try:
        answer, _ = asyncio.run(asyncio.wait_for(
            report_assistant._generate(report, "이 판정과 탐지 건수로 알 수 있는 내용과 다음 확인 사항을 짧게 설명해 주세요.",
                                       "summary", [], model, []),
            timeout=report_assistant.TOTAL_TIMEOUT_SECONDS))
        return {"state": "ready", "message": answer}
    except local_ai._LocalAIError as exc:
        return _status(exc.state, exc.code)
    except TimeoutError:
        return _status("error", "AI_TIMEOUT")


CONTEXT_LABELS = {
    "instruction_insertion": "문맥과 무관한 지시",
    "topic_shift": "주제 전환",
    "contradiction": "내용 간 모순 가능성",
}


def review_download_text(text, model, *, enabled=False, include_evidence=False):
    """Review verified text and optionally return grounded, masked local excerpts."""
    if enabled is not True:
        return _status("disabled", "AI_DISABLED")
    if not isinstance(text, str) or not text.strip():
        return _status("error", "AI_INPUT_EMPTY")
    if len(text) > local_ai.MAX_CHARS:
        return _status("error", "AI_INPUT_TOO_LARGE")
    # Apply the default privacy patterns even when the user's scan policy is looser.
    masked = DLPMasker().inspect(text)["sanitized_text"]
    result = local_ai.analyze_context(masked, model, enabled=True)
    if result["state"] != "ready":
        return _status(result["state"], result["reason_code"])
    counts = Counter(finding["kind"] for finding in result["findings"])
    labels = [f"{label} {counts[key]}건" for key, label in CONTEXT_LABELS.items() if counts[key]]
    message = "로컬 AI 문맥 검토에서 확인할 항목을 제안하지 않았어요."
    if labels:
        message = "로컬 AI 문맥 검토 후보 · " + ", ".join(labels)
    summary = {"state": "ready", "message": message, "categories": dict(counts)}
    if include_evidence:
        from ai_shield.watch.download_evidence import evidence_from_text
        summary["evidence"] = evidence_from_text(masked, result["findings"])
    return summary
