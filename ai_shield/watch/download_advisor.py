"""Per-download guidance from fixed inspection facts, optionally explained by local Ollama."""
import asyncio
import re
import unicodedata

from ai_shield.chat import local_ai, report_assistant
from ai_shield.watch.download_evidence import LABELS

_QUESTIONS = {
    "why": "이 다운로드에서 무엇을 확인했는지 판정과 주요 근거를 두 문장으로 설명해 주세요.",
    "next": "파일을 받은 사람이 지금 할 수 있는 조치를 한두 가지로 알려 주세요.",
    "coverage": "이번 검사에서 확인한 범위와 확인이 더 필요한 부분을 간단히 설명해 주세요.",
}
_EVIDENCE_CATEGORIES = {
    "hidden_private": "sensitive_data",
    "word_hidden": "word_hidden",
    "exfiltration": "privacy_request", "approval": "approval_coercion",
    "impersonation": "authority_spoofing", "protection": "control_bypass",
    "audit": "audit_tampering", "access": "unauthorized_access",
    "instruction": "advisory_instruction", "topic_shift": "topic", "contradiction": "contradiction",
}
_SPECIFIC = {
    "credentials": (LABELS["credentials"], "비밀번호나 인증번호를 제출하라는 문구가 발견됐습니다. 확인되지 않은 수신처에 입력하면 계정 정보가 노출될 수 있습니다.",
                    "문서가 알려준 입력창이나 답장으로 인증정보를 보내지 마세요. 평소 사용하던 공식 앱에서 계정 상태를 직접 확인하세요."),
    "qr": ("QR 목적지", "화면의 QR에 웹 주소 또는 앱 동작이 담겨 있습니다.",
           "QR을 따라가기 전에 발신자와 용도를 확인하세요. 필요한 서비스는 평소 사용하던 공식 앱에서 여세요."),
}
_DEFAULT_NEXT = {
    "ALLOW": "문서의 발신자와 예상한 내용이 맞는지 확인하세요.",
    "SANITIZE": "파일 업로드에서 다시 검사하면 재검사를 통과한 정제본을 받을 수 있습니다.",
    "REVIEW": "최근 검사에서 보류 사유를 확인하고, 필요하면 발신자에게 검토 가능한 파일을 다시 요청하세요.",
    "BLOCK": "파일을 열거나 전달하기 전에 발신자를 별도 경로로 확인하고 원본을 다시 요청하세요.",
    "ERROR": "다운로드가 완료됐는지 확인한 뒤 파일 업로드에서 다시 검사하세요.",
}
_OPEN_GUIDANCE = {
    "ALLOW": "검사한 범위에서 차단 신호가 발견되지 않았습니다. 이 결과만으로 파일을 열거나 실행할 때의 안전성을 확정할 수 없습니다.",
    "SANITIZE": "정제본이 재검사를 통과했습니다. 이 판정은 원본에 적용되지 않으며, 정제본을 실행할 때의 안전성까지 확인한 것은 아닙니다.",
    "REVIEW": "이 파일은 검토 보류 상태입니다. 보류 사유를 확인할 때까지 파일을 열거나 실행하지 마세요.",
    "BLOCK": "이 파일은 전달 차단 기준에 해당합니다. 원본을 열거나 실행하지 마세요.",
    "ERROR": "검사를 완료하지 못해 실행 위험을 판단할 수 없습니다. 검사를 마칠 때까지 파일을 열거나 실행하지 마세요.",
}
_OPEN_QUESTION = re.compile(
    r"(?:열어\s*(?:보아?|봐)?|열(?=면)|실행해\s*(?:보아?|봐)?|실행하(?=면)|실행시켜|더블\s*클릭해|설치해)\s*(?:도|면)"
    r"\s*(?:안\s*)?(?:돼|되|될|됩|괜찮|안전|위험|문제)|"
    r"(?:열어\s*볼|열|실행할|설치할)\s*수\s*있(?:나요|을까|습니까|어[?？])|"
    r"(?:열어\s*볼까|실행할까|열어도[?？]|실행해도[?？])|"
    r"(?:can|may|should)\s+i\s+(?:safely\s+)?(?:open|run|install)\s+(?:it|this|the\s+(?:file|attachment))\b|"
    r"(?:is\s+it\s+safe\s+to\s+)(?:open|run|install)\b", re.I)
_FILE_SAFETY = re.compile(
    r"(?:이거|이게|이건|그거|첨부\s*파일|파일|문서|원본|정제본)(?:는|은|이|가|도)?\s*(?:정말\s*|진짜\s*)?"
    r"(?:안전(?:해|한가|할까|합니|한지)|열어도\s*될지)|"
    r"^\s*(?:그럼\s*)?안전(?:해요?|한가요|할까요)\s*[?？]?\s*$|"
    r"\bis\s+(?:this|the)\s+(?:file|attachment)\s+safe\b", re.I)
_OTHER_OBJECT = re.compile(r"(?:검사|검증|점검|진단|테스트|앱|브라우저|설정|메뉴|회의|창문|대화창|보고서\s*화면)"
                           r"(?:를|을)?\s*(?:다시\s*)?$")


def asks_file_opening(question):
    """Recognize permission questions about the file currently under discussion."""
    if not isinstance(question, str) or not 0 < len(question) <= 4000:
        return False
    text = unicodedata.normalize("NFKC", question)
    return bool(_FILE_SAFETY.search(text) or any(
        not _OTHER_OBJECT.search(text[max(0, match.start() - 32):match.start()])
        for match in _OPEN_QUESTION.finditer(text)))


def file_opening_guidance(verdict):
    """Return only the observed verdict's fixed opening guidance."""
    return _OPEN_GUIDANCE.get(verdict, "") if isinstance(verdict, str) else ""
_AI_SCOPE = {
    "complete": "선택한 로컬 AI의 본문 검토가 완료됐습니다.",
    "queued": "로컬 AI 본문 검토는 대기 중입니다.", "running": "로컬 AI 본문 검토가 진행 중입니다.",
    "incomplete": "로컬 AI 본문 검토를 완료하지 못했습니다.",
    "skipped": "이번 파일의 본문은 로컬 AI가 읽지 않았습니다.",
    "disabled": "이번 파일의 본문은 로컬 AI가 읽지 않았습니다.",
    "not_run": "이번 파일의 본문은 로컬 AI가 읽지 않았습니다.",
}
_CONTEXT_SCOPE = {
    "complete": "기본 문맥 검사를 마쳤습니다.",
    "insufficient": "서로 비교할 문장이 부족해 주제 흐름을 충분히 판단하기 어렵습니다.",
    "incomplete": "기본 문맥 검사가 끝나지 않았습니다.",
}


def _coverage(row):
    if row.get("inspection_scope") == "header_only":
        return ["5 MiB를 넘는 파일이라 처음 4 KiB까지 형식 시그니처를 대조했습니다. 파일 본문은 검사하지 않았습니다."]
    coverage = []
    visual = row.get("visual")
    if isinstance(visual, dict):
        if visual.get("complete") is True:
            if visual.get("lines") == 0 and visual.get("qr") == 0:
                coverage.append("화면을 검사했지만 인식한 글자와 QR이 없습니다. 작거나 흐린 글자는 빠질 수 있습니다.")
            else:
                coverage.append("화면의 글자와 QR을 검사했습니다. 작거나 흐린 글자는 빠질 수 있습니다.")
        else:
            from ai_shield.files.file_report import unreadable_message
            coverage.append(unreadable_message(visual, pdf=bool(visual.get("unreadable_pages"))) or
                            "화면의 글자와 QR 검사를 완료하지 못했습니다.")
    context = row.get("context")
    state = context.get("state") if isinstance(context, dict) else None
    if isinstance(state, str) and state in _CONTEXT_SCOPE:
        coverage.append(_CONTEXT_SCOPE[state])
    ai = row.get("ai_context")
    state = ai.get("state") if isinstance(ai, dict) else None
    if isinstance(state, str) and state in _AI_SCOPE:
        coverage.append(_AI_SCOPE[state])
    return coverage or ["이 결과에서 세부 검사 범위를 확인할 수 없습니다."]


def _grounds(row):
    # Reconstruct every transmitted label from local vocabulary. In particular,
    # never copy the free-text reason, quote, filename, model notes or rule IDs.
    categories = report_assistant._CATEGORIES
    items = []
    evidence = row.get("evidence")
    for finding in evidence[:2] if isinstance(evidence, (list, tuple)) else ():
        kind = finding.get("kind") if isinstance(finding, dict) else None
        if kind == "credentials":
            items.append(_SPECIFIC["credentials"])
        elif isinstance(kind, str) and kind in _EVIDENCE_CATEGORIES:
            items.append(categories[_EVIDENCE_CATEGORIES[kind]])
    rules = row.get("rule_ids")
    rules = rules[:8] if isinstance(rules, (list, tuple)) else ()
    if row.get("signature_mismatch") is True or "FILE_RISK_SIGNATURE_MISMATCH" in rules:
        items.insert(0, categories["format"])
    if "VISUAL_QR_DESTINATION" in rules:
        items.append(_SPECIFIC["qr"])
    if "VISUAL_TEXT_UNREADABLE" in rules or (isinstance(row.get("visual"), dict) and
                                             row["visual"].get("reason") == "VISUAL_TEXT_UNREADABLE"):
        items.append(categories["unreadable_pixels"])
    if "WORD_HIDDEN_TEXT" in rules:
        items.append(categories["word_hidden"])
    if "FILE_RISK_EXECUTABLE_HEADER" in rules or "FILE_RISK_ACTIVE_EXTENSION" in rules:
        items.insert(0, categories["executable"])
    if not items:
        summary = row.get("summary")
        counts = summary.get("categories") if isinstance(summary, dict) else None
        if isinstance(counts, dict):
            for category, advice in categories.items():
                count = counts.get(category)
                if type(count) is int and 0 < count <= 1_000_000:
                    items.append(advice)
    return list(dict.fromkeys(items))[:2]


def advise_download(row, intent, model=None, *, enabled=False):
    """Answer one of the three fixed questions. A response never modifies the scan."""
    verdict = row.get("verdict") if isinstance(row, dict) else None
    if not isinstance(intent, str) or intent not in _QUESTIONS or not isinstance(verdict, str) or verdict not in _DEFAULT_NEXT:
        return {"state": "invalid", "engine": "offline-rules", "message": "다운로드 결과와 질문을 다시 선택해 주세요.", "notice": ""}
    summary = report_assistant._VERDICTS[verdict]
    scope = _coverage(row)
    grounds = _grounds(row)
    if intent == "why":
        facts = [summary] + [why for _, why, _ in grounds]
        if not grounds and verdict in {"REVIEW", "ERROR"}:
            facts.extend(scope[:1])
    elif intent == "next":
        facts = [step for _, _, step in grounds] or [_DEFAULT_NEXT[verdict]]
    else:
        facts = scope
    offline = {"state": "offline", "engine": "offline-rules", "message": " ".join(facts), "notice": ""}
    if enabled is not True:
        return offline
    if not local_ai._valid_model_name(model):
        return {**offline, "state": "unavailable", "notice": local_ai._MESSAGES["AI_MODEL_INVALID"]}
    evidence = [{"id": "E00", "verdict": verdict, "guidance": facts}]
    for number, (label, why, step) in enumerate(grounds, 1):
        evidence.append({"id": f"E{number:02d}", "label": label, "meaning": why, "next_step": step})
    report = {"summary": summary, "coverage": scope, "evidence": evidence}
    try:
        answer, _ = asyncio.run(asyncio.wait_for(
            report_assistant._generate(report, _QUESTIONS[intent], "fix" if intent == "next" else intent, [], model, []),
            timeout=report_assistant.TOTAL_TIMEOUT_SECONDS))
        return {"state": "ready", "engine": "local-llm", "message": answer, "notice": ""}
    except local_ai._LocalAIError as exc:
        code = exc.code
    except TimeoutError:
        code = "AI_TIMEOUT"
    return {**offline, "state": "unavailable", "notice": local_ai._MESSAGES[code]}
