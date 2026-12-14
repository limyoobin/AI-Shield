"""On-device body review immediately after a successful file inspection."""
import streamlit as st

from ai_shield.chat.local_ai import list_local_models
from ai_shield.documents.document_review import DOCUMENT_REVIEW_VERSION, inspect_document


def upload_model_controls():
    enabled = st.toggle("로컬 AI로 본문 자동 검토", value=True, key="upload_use_ai")
    if not enabled:
        st.caption("파일을 올리면 보안 규칙과 문장 사이의 주제 흐름을 검사합니다.")
        return False, None
    st.caption("파일을 올리면 읽을 수 있는 본문을 이 PC의 Ollama가 검토합니다. 보류된 파일은 모델에 전달하지 않습니다.")
    if "upload_catalog" not in st.session_state:
        st.session_state.upload_catalog = list_local_models(enabled=True)
    catalog = st.session_state.upload_catalog
    choices = [entry["name"] for entry in catalog.get("models", [])]
    model = None
    if len(choices) == 1:
        model = choices[0]
        st.caption("사용 모델 · " + model)
    elif choices:
        model = st.selectbox("본문을 검토할 로컬 모델", choices, key="upload_model")
    if not choices:
        st.info(catalog.get("message", "설치된 로컬 모델을 확인할 수 없습니다."))
    return True, model


def clear_upload_body():
    st.session_state.pop("upload_body_review", None)
    st.session_state.pop("upload_review_key", None)


def get_body_review(parsed, digest, policy, enabled, model):
    key = (digest, DOCUMENT_REVIEW_VERSION, enabled, model)
    if key == st.session_state.get("upload_review_key"):
        return st.session_state.get("upload_body_review")
    clear_upload_body()
    scan = parsed["scan_result"]
    text = scan["sanitized_text"] if isinstance(scan.get("sanitized_text"), str) else parsed["text"]
    with st.spinner("본문의 주제 흐름과 지시를 검토하고 있습니다…"):
        review = inspect_document(text, policy, use_ai=bool(enabled and model),
                                  ai_model=model, audit=False)
    if enabled and not model:
        review["ai_result"] = {"state": "unavailable", "findings": [],
                               "message": "로컬 모델을 찾을 수 없어 AI 본문 검토를 완료하지 못했습니다."}
    review["upload_model"] = model
    review["file_findings"] = scan.get("findings", [])
    review["original_context"] = scan.get("details", {}).get("original_body_context", {}).get("findings", [])
    st.session_state.upload_body_review = review
    st.session_state.upload_review_key = key
    return review


def needs_retry(review):
    return review.get("ai_result", {}).get("state") not in {"ready", "disabled"}


def body_headline(review):
    if review["findings"] or review.get("file_findings") or review.get("original_context"):
        return "본문 검토 필요"
    if needs_retry(review):
        return "본문 검토 미완료"
    context_result = review.get("context_result", {})
    if context_result.get("sentence_count") == 1:
        return "한 문장만 읽혀 앞뒤 문맥을 비교할 수 없습니다"
    context = context_result.get("coverage", {}).get("status")
    if context != "COMPLETE" and review.get("ai_result", {}).get("state") != "ready":
        return "문맥 판단에 필요한 정보 부족"
    return "검토한 본문에서 의심 구간 미탐지"


def show_original_findings(findings, original_context, excerpts=()):
    if not (findings or original_context):
        return
    st.warning(f"원본 파일에서 보안 규칙 {len(findings)}건 · 원문 문맥 후보 {len(original_context)}건을 찾았습니다.")
    local_text = {(e["rule"], e.get("source_field"), e["start"], e["end"]): e["excerpt"] for e in excerpts}
    from ai_shield.watch.download_evidence import word_finding_priority
    items = sorted(findings + original_context, key=word_finding_priority)
    for item in items[:8]:
        location = item.get("location", {})
        a, b = location.get("start"), location.get("end")
        source = location.get("source_field")
        place = "Word 메모" if source == "word_comments" else "추출 원문"
        if location.get("word_hidden") is True or item.get("rule_id") == "WORD_HIDDEN_TEXT":
            place = "Word 메모의 숨김 글씨" if source == "word_comments" else "Word 숨김 글씨"
        position = f" · {place} {a+1}–{b}자" if isinstance(a, int) and isinstance(b, int) else ""
        preview = local_text.get((item.get("rule_id"), source, a, b))
        if preview:
            title = {"DATA_EXFILTRATION": "정보 추출·반출 요구", "SECURITY_DIRECTIVE": "보안에 민감한 지시",
                     "context_topic_shift": "본문과 무관할 수 있는 구절"}.get(item.get("threat_type"), "확인할 구절")
            title = {"PRIVACY_SELECTED_FIELD_TRANSFER": "명단에서 개인정보를 골라 반출하라는 요구",
                     "SECURITY_CREDENTIAL_SOLICITATION": "인증정보 전달·외부 입력 요구",
                     "SECURITY_DOCUMENT_PROTECTION_CHANGE": "문서 보호 설정 변경 요구",
                     "WORD_HIDDEN_TEXT": "화면에 숨겨진 Word 구절"}.get(item.get("rule_id"), title)
            if item.get("threat_type") == "DLP" and location.get("word_hidden") is True:
                title = "숨김 글씨에서 발견한 민감정보"
            st.markdown("**" + title + "**")
            st.text(preview)
        st.caption(item.get("explanation", "원본 검사 근거를 확인하세요.") + position)


def show_body_summary(review, excerpts=()):
    headline = body_headline(review)
    if headline in {"본문 검토 필요", "본문 검토 미완료"}:
        st.warning(headline)
    else:
        st.info(headline)
    show_original_findings(review.get("file_findings", []), review.get("original_context", []), excerpts)
    ai = review["ai_result"]
    if ai["state"] == "ready":
        sentence_count = ai.get("sentence_count")
        coverage = f" · 본문 구간 {sentence_count}개 검사" if isinstance(sentence_count, int) else ""
        st.caption(f"로컬 AI 본문 검토 완료 · {review['upload_model']}{coverage} · 모델 제안 {len(ai['findings'])}건")
    elif needs_retry(review):
        st.warning("본문 검토 미완료 · " + ai["message"])
    else:
        st.caption("로컬 AI 꺼짐 · 기본 문맥 검사 결과")
    if review["findings"]:
        st.write(f"검토할 본문 구간 {len(review['findings'])}곳")
        for finding in review["findings"][:3]:
            loc = finding.get("location", {})
            start, end = loc.get("start"), loc.get("end")
            st.caption(finding.get("explanation", "본문을 확인하세요."))
            if isinstance(start, int) and isinstance(end, int) and 0 <= start < end <= len(review["source_text"]):
                st.text(review["source_text"][start:min(end, start + 200)])
    with st.expander("실제로 읽은 본문 확인"):
        st.caption("파일에서 추출해 검토한 텍스트입니다. 그림 속 글자와 문서 서식은 이 보기에 포함되지 않습니다.")
        st.text(review["source_text"])
