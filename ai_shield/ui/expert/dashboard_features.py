"""Paper-informed local workbenches. Original inputs never enter persisted reports."""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

from ai_shield.core.runtime_audit import ReplayAuditLogger, RuntimeAndPhishingGuard
from ai_shield.shared import BASE_DIR, RULESET_VERSION, make_finding, sha256, stages
from ai_shield.tools.sample_generator import SAMPLE_VERSION


def render_context_workbench(policy, collect_callback=None):
    from ai_shield.documents.context_workbench import render_context_workbench as render
    render(policy, collect_callback)

URL_REASONS = {
    "URL_BRAND_IMPERSONATION":"공식 도메인 경계와 일치하지 않는 브랜드 사칭 형태입니다.",
    "URL_USERINFO_CONFUSION":"@ 앞의 계정 정보가 실제 호스트처럼 보일 수 있습니다.",
    "URL_SENSITIVE_EXFILTRATION":"인코딩을 해제한 파라미터에서 민감정보 형태를 발견했습니다.",
    "URL_DESTINATION_NOT_ALLOWED":"현재 부서 정책의 허용 목적지에 포함되지 않습니다.",
    "URL_IDN_REVIEW":"국제화 도메인의 시각적 혼동 여부를 별도로 확인해야 합니다.",
    "URL_RISK_TLD":"주의가 필요한 최상위 도메인입니다. 이것만으로 피싱을 확정하지 않습니다.",
    "URL_INVALID_OR_UNSUPPORTED":"지원하지 않거나 올바르게 해석할 수 없는 URL입니다.",
}

def inspect_url_with_audit(url, policy, logger=None):
    started=time.perf_counter()
    result=RuntimeAndPhishingGuard().analyze_url(url,policy)
    checks=stages()
    checks["E"]={"status":"BLOCKED" if result["verdict"]=="BLOCK" else "PASS" if result["verdict"]=="ALLOW" else "DETECTED",
                 "reason":"네트워크 접속 없는 URL 구조·브랜드 경계·유출 파라미터 검사"}
    event={**result,"scan_id":uuid.uuid4().hex,"input_sha256":sha256(url.encode()),"source_type":"action",
           "hash_basis":"UTF-8 URL bytes; no normalization before hashing", "tool":"UNKNOWN",
           "url_analysis":{"hostname_summary":result["hostname_summary"]},"stages":checks,"can_sanitize":False,
           "ruleset_version":RULESET_VERSION,"policy_version":policy["version"],
           "policy_sha256":sha256(json.dumps(policy,sort_keys=True,ensure_ascii=False).encode()),
           "limitations":["오프라인 휴리스틱이며 사이트 방문·DNS·실시간 평판 조회를 수행하지 않았습니다."],
           "elapsed_ms":round((time.perf_counter()-started)*1000,3)}
    row=(logger or ReplayAuditLogger()).append(event,len(url.encode()),policy)
    event["audit_log_id"]=row["log_id"]
    return event

def audit_rag_decision(metadata, policy, phase, logger=None):
    """Registration has its own operation hash; it cannot masquerade as a text fixture."""
    if phase not in {"QUARANTINE_HELD","APPROVED","APPROVAL_HELD"}:
        raise ValueError("RAG_AUDIT_PHASE")
    accepted=bool(metadata.get("registered")) and phase=="APPROVED"
    reasons=metadata.get("reason_codes",[]) or ([] if accepted else ["RAG_REGISTRATION_HELD"])
    checks=stages()
    checks["D"]={"status":"PASS" if accepted else "BLOCKED","reason":"승인된 정제본의 문서·청크 등록 완료" if accepted else "문서·청크 등록 조건이 충족되지 않아 보류"}
    operation={"operation":"rag_registration_decision","phase":phase,
               "source_document_id":metadata.get("document_id","UNKNOWN"),"approved_sha256":metadata.get("approved_sha256")}
    encoded=json.dumps(operation,sort_keys=True,separators=(",",":")).encode()
    event={"scan_id":uuid.uuid4().hex,"input_sha256":sha256(encoded),"source_type":"action","verdict":"ALLOW" if accepted else "REVIEW",
           "risk_score":0 if accepted else 65,"stages":checks,"tool":"UNKNOWN","can_sanitize":False,
           "findings":[make_finding(reason,"rag_provenance","HIGH",{"kind":"action"},"RAG 등록 조건을 충족하지 못했습니다.") for reason in reasons],
           "reason_codes":reasons,"limitations":["메모리 문서 인덱스의 등록 결정이며 외부 도구 실행이 아닙니다."],
           "ruleset_version":RULESET_VERSION,"policy_version":policy["version"]}
    row=(logger or ReplayAuditLogger()).append(event,len(encoded),policy)
    return {"audit_log_id":row["log_id"],"scan_id":event["scan_id"],"verdict":event["verdict"],"stages":checks}

def evaluation_summary(policy, path=None):
    path=Path(path) if path else BASE_DIR/"reports"/"evaluation.json"
    try:
        if path.stat().st_size>2*1024*1024:
            raise ValueError("report size")
        report=json.loads(path.read_text(encoding="utf-8"))
        metrics=report["metrics"]
        expected={"ruleset":RULESET_VERSION,"policy":policy["version"],"sample":SAMPLE_VERSION}
        differences=[key for key,value in expected.items() if report.get("versions",{}).get(key)!=value]
        policy_hash=sha256(json.dumps(policy,sort_keys=True,ensure_ascii=False).encode())
        if report.get("policy_sha256")!=policy_hash:
            differences.append("policy_snapshot")
        rows=report.get("samples",[])
        medians=[float(r["latency_median_ms"]) for r in rows]
        p95s=[float(r["latency_p95_ms"]) for r in rows]
        structure,clean,dlp,rag=(metrics[key] for key in ["structure_anomaly_detection","body_preserving_sanitization","dlp_false_positive","rag_source_linkage"])
        cards=[
            {"label":"구조 이상 검출","value":f"{structure['TP']} / {structure['denominator']}","detail":f"TP {structure['TP']} · FN {structure['FN']}"},
            {"label":"본문 보존 정제","value":f"{clean['success']} / {clean['denominator']}","detail":f"미지원 공격 {clean['unsupported_attack_samples']}개 별도"},
            {"label":"DLP 오탐","value":f"{dlp['FP']} / {dlp['denominator']}","detail":f"정상 대조 TN {dlp['TN']} · 샘플 단위"},
            {"label":"합성 출처 연결","value":f"{rag['matches']} / {rag['denominator']}","detail":"모의 호출의 문서·청크 연결"},
            {"label":"샘플별 중앙값","value":f"{min(medians):.2f}–{max(medians):.2f} ms","detail":f"샘플별 p95 {min(p95s):.2f}–{max(p95s):.2f} ms"},
        ]
        return {"available":True,"current":not differences,"version_differences":differences,"cards":cards,
                "report":report,"reason":"CURRENT" if not differences else "PREVIOUS_CONFIGURATION"}
    except (OSError,ValueError,KeyError,TypeError):
        return {"available":False,"current":False,"reason":"REPORT_MISSING_OR_INVALID","cards":[]}

def render_rag_workbench(policy, collect_callback=None):
    import streamlit as st
    st.markdown("#### 내 문서 검역·등록")
    st.caption("UTF-8 TXT 또는 텍스트를 검사하고, 검증된 정제본을 승인해야 메모리의 문서 인덱스에 등록합니다.")
    with st.container(border=True):
        columns=st.columns(3)
        columns[0].markdown("**사용자 목적**  \n문서 요약·번역")
        columns[1].markdown("**허용 행동**  \n승인한 등록 문서 읽기")
        columns[2].markdown("**제한 범위**  \n쉘·비밀 파일·외부 전송 차단")
    guard=st.session_state.setdefault("rag_workbench_guard",RuntimeAndPhishingGuard())
    policy_digest=sha256(json.dumps(policy,sort_keys=True,ensure_ascii=False).encode())
    previous_policy=st.session_state.get("rag_workbench_policy")
    if previous_policy is not None and previous_policy!=policy_digest:
        guard.clear_documents()
        for key in ["rag_pending","rag_registration","rag_read_result"]: st.session_state.pop(key,None)
        st.info("정책이 변경되어 이전 문서 등록·승인을 해제했습니다. 다시 검역하세요.")
    st.session_state.rag_workbench_policy=policy_digest
    upload=st.file_uploader("RAG 문서 · UTF-8 TXT",type=["txt"],key="rag_document_upload")
    text=st.text_area("문서 내용",height=150,max_chars=100000,key="rag_document_text",
                      placeholder="CHUNK-01\n업무 문서를 입력하세요. 청크 표기가 없어도 등록할 수 있습니다.")
    source=None
    if upload is not None:
        if upload.size>400000:
            st.error("텍스트 파일은 400,000바이트 이하만 읽습니다.")
        else:
            try: source=upload.getvalue().decode("utf-8-sig",errors="strict")
            except UnicodeError: st.error("UTF-8 문서만 지원합니다.")
    else:
        source=text
    quarantine_clicked=st.button("문서 검역",key="rag_quarantine",type="primary")
    if quarantine_clicked and not source:
        st.info("검역할 문서를 입력하거나 UTF-8 TXT 파일을 선택하세요.")
    if quarantine_clicked and source:
        metadata=guard.register_document(source,policy,require_approval=True)
        result=metadata["scan_result"]
        try:
            row=ReplayAuditLogger().append(result,result["input_length"],policy)
            result["audit_log_id"]=row["log_id"]
            if metadata["verdict"] not in {"ALLOW","SANITIZE"}:
                metadata["registration_audit"]=audit_rag_decision(metadata,policy,"QUARANTINE_HELD")
        except Exception:
            guard._pending_documents.clear()
            metadata.update(verdict="ERROR",approval_required=False,reason_codes=["AUDIT_WRITE_FAILED"])
            result.update(verdict="ERROR",can_sanitize=False,audit_status="ERROR")
            result["reason_codes"].append("AUDIT_WRITE_FAILED")
        if collect_callback: collect_callback(result)
        st.session_state.rag_pending=metadata
        st.session_state.pop("rag_registration",None)
        st.session_state.pop("rag_read_result",None)
        st.rerun()
    pending=st.session_state.get("rag_pending")
    if pending:
        result=pending["scan_result"]
        if pending["verdict"] in {"ALLOW","SANITIZE"}:
            if st.session_state.get("rag_registration",{}).get("registered"):
                st.success("검역 및 승인 등록 완료 · 아래는 검증된 정제본입니다.")
            else:
                st.success("검역 완료 · 아직 등록하지 않았습니다. 아래 정제본을 확인하세요.")
        else:
            st.error("등록 보류 · "+", ".join(pending.get("reason_codes") or result.get("reason_codes",[])))
        st.code(result.get("sanitized_text") or "전달 가능한 텍스트 없음",language=None)
        with st.expander("원문·정제본 해시와 청크 미리보기"):
            st.caption("원문 SHA-256: "+pending["document_id"])
            if pending.get("approved_sha256"): st.caption("정제본 SHA-256: "+pending["approved_sha256"])
            st.dataframe(pending.get("chunks",[]),hide_index=True,use_container_width=True)
        unchanged=source is not None and sha256(source.encode())==pending["document_id"]
        if not unchanged: st.info("문서 내용이 변경되었습니다. 다시 검역하세요.")
        if st.button("정제본 승인 및 등록",disabled=not(pending.get("approval_required") and unchanged),key="rag_approve"):
            registration=guard.approve_document(pending["approval_id"],policy)
            try:
                registration["registration_audit"]=audit_rag_decision(registration,policy,"APPROVED" if registration.get("registered") else "APPROVAL_HELD")
            except Exception:
                guard.clear_documents()
                registration.update(registered=False,verdict="ERROR",reason_codes=["AUDIT_WRITE_FAILED"])
            st.session_state.rag_registration=registration
            st.session_state.pop("rag_read_result",None)
            pending["approval_required"]=False
            st.rerun()
    registration=st.session_state.get("rag_registration")
    if registration:
        if registration.get("registered"):
            st.success("승인한 정제본을 등록했습니다. 원문은 문서 인덱스에 보관하지 않습니다.")
            st.dataframe(registration["chunks"],column_config={"chunk_id":"청크 ID","chunk_sha256":"승인된 청크 SHA-256"},hide_index=True,use_container_width=True)
            if st.button("등록 문서 읽기 검사",key="rag_read_check"):
                doc=registration["document_id"]
                intent={"task":"summarize_translate","allowed_document_ids":[doc]}
                provenance={"source_document_id":doc,"source_chunk_ids":[registration["chunks"][0]["chunk_id"]]}
                outcome=guard.dispatch_mock(intent,{"tool":"documents.read","args":{"document_id":doc}},provenance,policy)
                st.session_state.rag_read_result=outcome
            read=st.session_state.get("rag_read_result")
            if read and read["guard"].get("source_document_id")==registration["document_id"]:
                st.info("Guard 판정: "+read["guard"]["verdict"]+" · "+read["execution"]+" · 외부 도구 실행 없음")
        else:
            st.warning("등록하지 않았습니다: "+", ".join(registration["reason_codes"]))
    if st.button("등록 문서·대기 상태 비우기",key="rag_clear"):
        guard.clear_documents()
        for key in ["rag_pending","rag_registration","rag_read_result"]: st.session_state.pop(key,None)
        st.rerun()

def render_url_inspector(policy):
    import streamlit as st
    st.markdown("#### URL 오프라인 검사")
    st.caption("주소에 접속하지 않고 도메인 경계, 사칭 형태, 인코딩된 유출 파라미터를 검사합니다.")
    with st.form("url_inspection_form"):
        url=st.text_input("검사할 URL",placeholder="https://naver.com/",max_chars=8192,key="url_inspection_value")
        submitted=st.form_submit_button("URL 검사",type="primary")
    if submitted:
        st.session_state.pop("url_inspection_result",None)
        if not url:
            st.info("검사할 URL을 입력하세요.")
        else:
            try: st.session_state.url_inspection_result=inspect_url_with_audit(url,policy)
            except Exception: st.error("검사·감사 기록에 실패했습니다. 입력은 저장하지 않았으며 주소에 접속하지 않았습니다.")
    outcome=st.session_state.get("url_inspection_result")
    if outcome and sha256(url.encode())!=outcome["input_sha256"]:
        st.info("주소가 변경되었습니다. [URL 검사]를 눌러 새 주소를 검사하세요.")
        outcome=None
    if outcome:
        policy_hash=sha256(json.dumps(policy,sort_keys=True,ensure_ascii=False).encode())
        if outcome.get("policy_sha256")!=policy_hash:
            st.warning("이 결과는 이전 정책으로 검사했습니다. 현재 정책으로 다시 검사하세요.")
            return
        label={"ALLOW":"검사 범위 내 위험 징후 미탐지","REVIEW":"추가 검토 필요","BLOCK":"정책상 차단"}[outcome["verdict"]]
        getattr(st,{"ALLOW":"success","REVIEW":"warning","BLOCK":"error"}[outcome["verdict"]])(label)
        st.caption(f"규칙 점수 {outcome['risk_score']}/100 · 호스트 요약 {outcome['hostname_summary']} · {outcome['elapsed_ms']:.2f} ms")
        for reason in outcome["reason_codes"]: st.write("• "+URL_REASONS.get(reason,reason))
        st.caption("허용 도메인 판정도 외부 전송 권한을 부여하지 않습니다. 전체 URL과 파라미터는 감사 로그에 저장하지 않습니다.")
    with st.expander("공식 주소와 사칭 주소 비교"):
        examples=["https://naver.com/","https://nid.naver.com/","https://nid-naver-security.com/collect","https://naver.com.evil.test/"]
        st.dataframe([{"합성 비교 주소":value,"실제 엔진 판정":RuntimeAndPhishingGuard().analyze_url(value,policy)["verdict"]} for value in examples],hide_index=True,use_container_width=True)

def render_research_evidence(policy):
    import streamlit as st
    st.markdown("#### 논문 5.1 · 실측 검증")
    summary=evaluation_summary(policy)
    if not summary["available"]:
        st.info("평가 보고서가 없습니다. python -m ai_shield.tools.evaluation --repeats 30으로 생성하세요.")
        return
    report=summary["report"]
    if not summary["current"]:
        st.warning("이전 설정의 측정 결과입니다. 현재 설정과 다른 항목: "+", ".join(summary["version_differences"])+". 재평가가 필요합니다.")
    st.caption(f"독립 합성 표본 {report['independent_samples']}개 · 표본별 워밍업 {report['timing']['warmups_per_sample']}회 / 측정 {report['timing']['repeats_per_sample']}회 · 브라우저 왕복·OCR 제외")
    for column,card in zip(st.columns(5),summary["cards"]):
        column.metric(card["label"],card["value"],help=card["detail"])
        column.caption(card["detail"])
    st.caption(report["scope"])
    with st.expander("표본별 시간·환경·버전 확인"):
        st.write("측정 시각: "+report["generated_at"])
        st.json({"versions":report["versions"],"environment":report["environment"],"timing":report["timing"]})
        st.dataframe([{key:r.get(key) for key in ["fixture_id","verdict","latency_median_ms","latency_p95_ms"]} for r in report["samples"]],hide_index=True,use_container_width=True)
