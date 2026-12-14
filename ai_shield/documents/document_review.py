"""In-memory document review; advisory choices never grant security approval."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from ai_shield.chat.local_ai import analyze_context
from ai_shield.core.content_security import DLPMasker, apply_spans
from ai_shield.core.security_core import SecurityPipeline
from ai_shield.documents.document_context import analyze_document_context
from ai_shield.shared import (
    MAX_FILE_BYTES,
    MAX_TEXT_CHARS,
    RASTER_EXTENSIONS,
    RULESET_VERSION,
    VISUAL_EXTENSIONS,
    sha256,
)

DOCUMENT_REVIEW_VERSION = "document-review-1.3.0"


def policy_fingerprint(policy):
    return sha256(json.dumps(policy, sort_keys=True, ensure_ascii=False).encode("utf-8"))


def review_fingerprint(text, policy):
    return sha256(
        json.dumps(
            {
                "text": text,
                "policy": policy,
                "ruleset": RULESET_VERSION,
                "review_version": DOCUMENT_REVIEW_VERSION,
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
    )


def review_is_current(review, current_text, policy):
    return (
        isinstance(review, dict)
        and isinstance(current_text, str)
        and review.get("source_text") == current_text
        and review.get("input_sha256") == sha256(current_text.encode("utf-8"))
        and review.get("policy_sha256") == policy_fingerprint(policy)
        and review.get("ruleset_version") == RULESET_VERSION
        and review.get("review_version") == DOCUMENT_REVIEW_VERSION
        and review.get("fingerprint") == review_fingerprint(current_text, policy)
    )


def _eligible(result):
    return (
        result.get("verdict") in {"ALLOW", "SANITIZE"}
        and result.get("can_sanitize") is True
        and isinstance(result.get("sanitized_text"), str)
    )


def _finding_id(source, finding, digest):
    basis = {
        "source": source,
        "rule": finding.get("rule_id"),
        "location": finding.get("location"),
        "document": digest,
    }
    return sha256(json.dumps(basis, sort_keys=True, ensure_ascii=False).encode())[:24]


def _span(finding):
    location = finding.get("location", {})
    start, end = location.get("start"), location.get("end")
    return (start, end) if type(start) is int and type(end) is int and start < end else None


_SECURITY_PRECEDENCE = {
    "PROMPT_INJECTION",
    "CONTEXT_ANOMALY",
    "INSPECTION_LIMIT",
    "SECURITY_DIRECTIVE",
    "DATA_EXFILTRATION",
}


def _combine_findings(findings):
    """Preserve security findings, then keep one advisory per exact span."""
    combined = [item for item in findings if item["source"] == "security"]
    protected = [
        (span, item)
        for item in combined
        if item.get("threat_type") in _SECURITY_PRECEDENCE and (span := _span(item))
    ]
    advisory = [item for item in findings if item["source"] != "security"]
    # Prefer specific instructions and contradictions over a general topic change.
    advisory.sort(
        key=lambda item: item.get("threat_type") not in {"context_instruction", "context_contradiction"}
    )
    by_span = {}
    for item in advisory:
        span = _span(item)
        if span is None:
            combined.append(item)
            continue
        start, end = span
        match = next((prior for (a, b), prior in protected if start < b and a < end), None)
        if match is None:
            match = by_span.get(span)
        if match is None:
            by_span[span] = item
            combined.append(item)
            continue
        engines = match.setdefault("supporting_engines", [])
        if item["source"] not in engines:
            engines.append(item["source"])
    return combined


def inspect_document(text, policy, *, use_ai=False, ai_model=None, audit=True):
    """Inspect once on explicit user action; retain raw text in session memory only."""
    if not isinstance(text, str):
        raise ValueError("DOCUMENT_TEXT_REQUIRED")  # noqa: TRY004 - preserve the review API error contract.
    digest = sha256(text.encode("utf-8"))
    security = SecurityPipeline(audit=audit).scan_text(text, policy)
    context = analyze_document_context(text)
    ai = {
        "state": "disabled",
        "engine": "ollama-local",
        "findings": [],
        "message": "로컬 AI를 사용하지 않았어요.",
        "advisory": True,
    }
    if use_ai is True:
        # Mask known sensitive spans before local inference. Equal-length substitution
        # keeps the model's character positions aligned with the user's review copy.
        masked = list(text)
        for start, end, _ in DLPMasker().inspect(text)["spans"]:
            masked[start:end] = "＊" * (end - start)
        ai = analyze_context("".join(masked), ai_model or "", enabled=True)
    findings, seen = [], set()
    for source, result in [("security", security), ("context", context), ("ai", ai)]:
        for finding in result.get("findings", []):
            item = copy.deepcopy(finding)
            item.update(
                source=source, id=_finding_id(source, finding, digest), advisory=source != "security"
            )
            if item["id"] not in seen:
                findings.append(item)
                seen.add(item["id"])
    findings = _combine_findings(findings)
    return {
        "source_text": text,
        "security_result": security,
        "context_result": context,
        "ai_result": ai,
        "findings": findings,
        "fingerprint": review_fingerprint(text, policy),
        "input_sha256": digest,
        "policy_sha256": policy_fingerprint(policy),
        "ruleset_version": RULESET_VERSION,
        "review_version": DOCUMENT_REVIEW_VERSION,
    }


def _held(reason, message, review=None, security_result=None):
    return {
        "text": None,
        "security_result": security_result,
        "can_download": False,
        "reason": reason,
        "message": message,
        "fingerprint": review.get("fingerprint") if isinstance(review, dict) else None,
    }


def _merge_exclusions(choices: list[tuple[int, int, str]]) -> list[tuple[int, int, str]] | None:
    """Merge removals in source order. None means opposite choices overlap."""
    furthest = {"keep": 0, "remove": 0}
    merged = []
    for start, end, choice in sorted(choices):
        opposite = "keep" if choice == "remove" else "remove"
        # Ranges are half-open. Touching ranges are not a conflict.
        if start < furthest[opposite]:
            return None
        furthest[choice] = max(end, furthest[choice])
        if choice == "keep":
            continue
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], furthest["remove"], "")
        else:
            merged.append((start, end, ""))
    return merged


def prepare_review(review, decisions, current_text, policy, *, audit=True):
    """Apply user-selected advisory exclusions and recheck the actual output."""
    if not review_is_current(review, current_text, policy):
        return _held("DOCUMENT_CHANGED", "문서나 설정이 바뀌었어요. 다시 검사해 주세요.", review)
    if "upload_model" in review and review["ai_result"].get("state") not in {"ready", "disabled"}:
        return _held(
            "UPLOAD_AI_INCOMPLETE",
            "선택한 로컬 AI 검토가 끝나지 않았습니다. 파일 업로드에서 다시 검토하세요.",
            review,
        )
    baseline = review.get("security_result", {})
    if not _eligible(baseline):
        return _held(
            "SECURITY_HOLD",
            "보안 검사에서 전달을 보류했어요. 원문을 수정한 뒤 다시 검사해 주세요.",
            review,
            baseline,
        )
    if not isinstance(decisions, dict):
        return _held("INVALID_DECISIONS", "검토 선택을 확인할 수 없어요. 다시 선택해 주세요.", review)
    advisory = {
        item["id"]: item
        for item in review.get("findings", [])
        if item.get("source") in {"context", "ai"}
    }
    if set(decisions) - set(advisory) or any(
        not isinstance(value, str) or value not in {"keep", "remove"} for value in decisions.values()
    ):
        return _held(
            "INVALID_DECISIONS", "검토 항목과 선택이 일치하지 않아요. 다시 검사해 주세요.", review
        )
    if set(decisions) != set(advisory):
        return _held("REVIEW_INCOMPLETE", "각 문장을 유지할지 제외할지 선택해 주세요.", review)
    choices = []
    for item_id, finding in advisory.items():
        if item_id != _finding_id(finding["source"], finding, review["input_sha256"]):
            return _held("INVALID_FINDING", "검토 위치를 확인할 수 없어요. 다시 검사해 주세요.", review)
        location = finding.get("location", {})
        start, end = location.get("start"), location.get("end")
        if (
            type(start) is not int
            or type(end) is not int
            or not 0 <= start < end <= len(current_text)
            or location.get("source_field") == "html"
        ):
            return _held("INVALID_FINDING", "검토 위치를 확인할 수 없어요. 다시 검사해 주세요.", review)
        choices.append((start, end, decisions[item_id]))
    merged = _merge_exclusions(choices)
    if merged is None:
        return _held(
            "REVIEW_CONFLICT",
            "겹치는 구간에 유지와 제외가 함께 선택됐어요. 선택을 같게 맞춰 주세요.",
            review,
        )
    candidate = apply_spans(current_text, merged)
    final = SecurityPipeline(audit=audit).scan_text(candidate, policy)
    if not _eligible(final):
        return _held(
            "FINAL_SECURITY_HOLD",
            "검토본의 보안 검사를 통과하지 못했어요. 원문을 수정한 뒤 다시 검사해 주세요.",
            review,
            final,
        )
    return {
        "text": final["sanitized_text"],
        "security_result": final,
        "can_download": True,
        "reason": "READY",
        "message": "선택을 반영하고 보안 검사를 마쳤어요.",
        "fingerprint": review["fingerprint"],
        "removed_count": sum(choice == "remove" for choice in decisions.values()),
        "kept_count": sum(choice == "keep" for choice in decisions.values()),
        "output_sha256": sha256(final["sanitized_text"].encode("utf-8")),
    }


def parse_upload(
    filename,
    data,
    policy=None,
    *,
    antivirus_enabled=False,
    prior_antivirus_detection=False,
    include_local_excerpts=False,
):
    from ai_shield.shared import load_policy

    active_policy = policy or load_policy()
    if (
        not isinstance(filename, str)
        or not isinstance(data, bytes)
        or not data
        or len(data) > MAX_FILE_BYTES
    ):
        return {"text": None, "error": "FILE_LIMIT", "message": "5 MiB 이하의 문서 파일을 넣어 주세요."}
    suffix = Path(filename).suffix.lower()
    excerpts = []
    visual_quotes = []
    body_preview = []
    scan_options = {"local_excerpt_sink": excerpts} if include_local_excerpts else {}
    if include_local_excerpts and suffix == ".hwp":
        scan_options["local_body_preview"] = body_preview
    if include_local_excerpts and suffix in VISUAL_EXTENSIONS | {".html", ".htm", ".hwp"}:
        from ai_shield.watch.download_evidence import evidence_from_text, merge_evidence

        def collect(source, findings):
            if suffix == ".hwp":
                findings = [f for f in findings if f.get("location", {}).get("embedded_image")]
                if not findings:
                    return
            visual_quotes[:] = merge_evidence(visual_quotes, evidence_from_text(source, findings))

        scan_options["local_evidence_callback"] = collect
    result = SecurityPipeline().scan_file(
        filename,
        data,
        active_policy,
        context={
            "visual_review": True,
            "antivirus_enabled": antivirus_enabled is True,
            "antivirus_tempfiles_allowed": antivirus_enabled is True,
            "prior_antivirus_detection": prior_antivirus_detection is True,
        },
        **scan_options,
    )
    if not _eligible(result):
        message = "파일 검사가 보류됐어요. 아래에서 탐지 근거를 확인해 주세요."
        if suffix in VISUAL_EXTENSIONS:
            from ai_shield.files.file_report import unreadable_message

            message = (
                unreadable_message(
                    result.get("details", {}).get("visual_review", {}), pdf=suffix == ".pdf"
                )
                or message
            )
        if suffix in {".hwp", ".hwpx"}:
            from ai_shield.files.hwp_security import hangul_hold_message

            message = hangul_hold_message(result.get("reason_codes", [])) or message
        if suffix in {".docx", ".doc", ".docm"}:
            from ai_shield.files.word_security import word_hold_message

            message = word_hold_message(result.get("reason_codes", [])) or message
        exports = [f for f in result.get("findings", []) if f.get("threat_type") == "DATA_EXFILTRATION"]
        if exports:
            source = (
                "Word 숨김 글씨"
                if any(f.get("location", {}).get("word_hidden") is True for f in exports)
                else "본문"
            )
            message = source + "에서 정보 추출·반출을 요구하는 지시를 발견해 파일 전달을 보류했습니다."
        return {
            "text": None,
            "error": "FILE_SECURITY_HOLD",
            "message": message,
            "scan_result": result,
            **(
                {"local_body_preview": body_preview[0]}
                if body_preview and result.get("verdict") == "REVIEW"
                else {}
            ),
            "local_excerpts": excerpts if result.get("verdict") == "REVIEW" else [],
            "source_quotes": visual_quotes if result.get("verdict") == "REVIEW" else [],
        }
    if suffix == ".txt":
        if data.startswith((b"MZ", b"%PDF-", b"\x89PNG", b"\xff\xd8")):
            return {
                "text": None,
                "error": "FILE_TYPE_MISMATCH",
                "message": "확장자와 파일 내용이 달라요. 전문 도구에서 파일 형식을 확인해 주세요.",
            }
        try:
            text = data.decode("utf-8-sig", errors="strict")
        except UnicodeError:
            return {
                "text": None,
                "error": "UTF8_REQUIRED",
                "message": "UTF-8로 저장한 텍스트 파일을 넣어 주세요.",
            }
        if len(text) > MAX_TEXT_CHARS or "\0" in text:
            return {
                "text": None,
                "error": "TEXT_LIMIT",
                "message": "10만 자 이하의 일반 텍스트 문서를 넣어 주세요.",
            }
        return {
            "text": text,
            "error": None,
            "scan_result": result,
            "local_excerpts": excerpts,
            "message": "파일 보안 검사를 마쳤어요. 본문의 문맥 검사도 이어서 할 수 있어요.",
        }
    if suffix in RASTER_EXTENSIONS:
        return {
            "text": None,
            "error": None,
            "scan_result": result,
            "message": "이미지 파일 보안 검사를 마쳤어요. 아래 결과에서 형식·구조·검사 범위를 확인해 주세요.",
        }
    text = result.get("sanitized_text", "")
    if not text.strip() or len(text) > MAX_TEXT_CHARS:
        return {
            "text": None,
            "error": None,
            "scan_result": result,
            "message": "파일 검사는 완료했지만 문맥 검사에 사용할 본문은 읽지 못했어요.",
        }
    return {
        "text": text,
        "error": None,
        "scan_result": result,
        "local_excerpts": excerpts,
        "message": "파일 검사 후 읽을 수 있는 본문을 텍스트로 가져왔어요. 서식과 원본 파일은 내보내지 않아요.",
    }
