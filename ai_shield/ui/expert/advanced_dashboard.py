"""Specialist console: persistent tool rail, focused work area and evidence pane."""
from __future__ import annotations

import copy
import uuid

import streamlit as st

from ai_shield.core.security_core import ReplayAuditLogger, RuntimeAndPhishingGuard, SecurityPipeline
from ai_shield.documents.context_workbench import (
    privacy_signal_labels,
    render_context_workbench,
    review_fingerprint,
)
from ai_shield.documents.document_review import policy_fingerprint
from ai_shield.shared import BASE_DIR, RULESET_VERSION, load_policy, save_policy
from ai_shield.ui.dashboard_state import metric_counts, remember_scan, retain_expert_inputs
from ai_shield.ui.dashboard_ui import CSS, esc, location_label, overview_markup
from ai_shield.ui.expert.expert_style import (
    empty_evidence_markup,
    rail_brand_markup,
    tool_heading_markup,
    workspace_css,
)
from ai_shield.ui.expert.expert_tools import (
    render_audit_tool,
    render_file_tool,
    render_rag_tool,
    render_text_tool,
    render_url_tool,
)

TOOLS = {
    "문맥 검사": ("문맥 검사", "문서 내 승인 요구, 보안 우회 및 정보 반출 지시를 검사합니다."),
    "민감정보 검사": ("민감정보 검사", "인증 키, 연락처와 비밀번호를 탐지하고 정제 결과를 확인합니다."),
    "파일 검사": ("파일 검사", "파일 형식, 내부 구조 및 숨겨진 추가 데이터를 검사합니다."),
    "문서·행동 검사": ("문서·행동 검사", "검사 문서의 출처와 도구 호출 제안의 허용 범위를 확인합니다."),
    "URL 검사": ("URL 검사", "대상 주소에 접속하지 않고 사칭 도메인과 정보 유출 단서를 검사합니다."),
    "검사 기록": ("검사 기록", "감사 기록을 조회하고 검증된 합성 입력으로 검사를 재현합니다."),
    "결과 보고서": ("결과 보고서", "검사 근거와 후속 조치를 확인하고 선택한 결과에 대해 질문합니다."),
}

# Interrupt Streamlit's widget cleanup for deliberate cross-tool input persistence.
# Upload bytes are separately bounded and retained by expert_tools, never assigned to a file widget.
retain_expert_inputs(st.session_state)
for name in ("scan_registry", "trace_registry", "scan_policy_fingerprints"):
    st.session_state.setdefault(name, {})
st.session_state.setdefault("context_document", "")
st.session_state.setdefault("expert_tool", "문맥 검사")
st.session_state.expert_tool_choice = st.session_state.expert_tool
policy = load_policy()
engine = SecurityPipeline()
audit = ReplayAuditLogger()


def collect(result):
    remember_scan(st.session_state.scan_registry, result)
    if result.get("scan_id"):
        st.session_state.scan_policy_fingerprints[result["scan_id"]] = policy_fingerprint(policy)
    return result


def choose_tool():
    st.session_state.expert_tool = st.session_state.expert_tool_choice


def open_report(scan_id):
    st.session_state.expert_report_selection = scan_id
    st.session_state.expert_tool = "결과 보고서"


def demo_run():
    from ai_shield.tools.sample_generator import generate_samples
    generate_samples()
    session_id = str(uuid.uuid4())
    text = (BASE_DIR/"samples"/"dlp_and_rag_sample.txt").read_text(encoding="utf-8")
    paste = collect(engine.scan_text(text, policy))
    raw = (BASE_DIR/"samples"/"eof_injected_image.png").read_bytes()
    scanned = collect(engine.scan_file("eof_injected_image.png", raw, policy))
    rag = RuntimeAndPhishingGuard().demo_scenario(policy, audit=True)
    st.session_state.trace_registry[session_id] = rag
    ids = {paste["scan_id"], scanned["scan_id"]}
    rows = [row for row in audit.read() if row.get("scan_id") in ids]
    st.session_state.demo_session = {"demo_session_id":session_id,"paste":paste,"file":scanned,"rag":rag,"audit":rows,"file_bytes":raw}


def render_controls():
    with st.container(key="expert_controls"):
        identity, demo, settings, options = st.columns([2.5, 1.15, 1.25, 1.3], gap="small")
        identity.markdown('<div class="console-identity"><strong>전문 도구</strong><span>워크스페이스</span></div>', unsafe_allow_html=True)
        demo.button("데모 시나리오 실행", on_click=demo_run, width="stretch")
        with settings.popover("정책 및 DLP 설정", width="stretch"):
            modes = ["Standalone Local Mode", "Enterprise Policy Mode"]
            mode = st.radio("운영 모드", modes, index=modes.index(policy.get("mode")) if policy.get("mode") in modes else 0,
                            format_func=lambda value:"개인용 로컬 모드" if value == modes[0] else "기업 정책 로컬 데모")
            departments = list(policy.get("departments", {"일반":["example.com"]}))
            department = st.selectbox("부서", departments, index=departments.index(policy.get("department")) if policy.get("department") in departments else 0)
            domains = st.text_area("허용 도메인 · 줄마다 하나", "\n".join(policy.get("departments", {}).get(department, policy.get("allowed_domains", []))), height=105)
            dlp = copy.deepcopy(policy.get("dlp", {}))
            for name, label in [("api_key","API 키"),("email","이메일"),("phone","전화번호"),("password","비밀번호"),("rrn","주민번호 형태")]:
                dlp[name] = st.checkbox(label, value=dlp.get(name, True), key="policy_"+name)
            if st.button("정책 저장", width="stretch"):
                updated = copy.deepcopy(policy)
                updated.update(mode=mode, department=department, allowed_domains=[line.strip() for line in domains.splitlines() if line.strip()], dlp=dlp)
                updated.setdefault("departments", {})[department] = updated["allowed_domains"]
                save_policy(updated)
                st.session_state.pop("demo_session", None)
                st.rerun()
            st.caption("기업 모드는 한 PC에서 부서 정책을 재현합니다.")
        with options.popover("화면 및 시연 옵션", width="stretch"):
            capture = st.toggle("논문 전체 UI 캡처 모드", key="expert_paper_mode")
            privacy = st.toggle("민감정보 숨김", value=True, key="expert_privacy")
            if st.button("샘플 파일 자동 생성", width="stretch"):
                from ai_shield.tools.sample_generator import generate_samples
                generate_samples()
                st.success("합성 샘플 생성 완료")
            st.caption("PNG·JPEG·PDF를 올리면 이 PC에서 화면 속 글자와 QR을 검사합니다. 로컬 AI 본문 검토는 별도로 선택할 수 있습니다.")
            st.caption(policy["version"]+" · "+RULESET_VERSION)
            with st.expander("로컬 환경 상세"):
                from ai_shield.files.ocr_adapter import OCRAdapter
                try: status=OCRAdapter().status()
                except Exception: status={"ready":False,"status":"SKIPPED","reason":"OCR_STATUS_UNAVAILABLE"}
                st.json(status)
    return capture, privacy


def render_paper():
    demo = st.session_state.get("demo_session")
    progress = ["대기"]*6
    if demo:
        results = [demo["paste"], demo["file"]]
        progress = ["수신 완료", "위협 탐지" if any(r.get("findings") for r in results) else "범위 내 미탐지",
                    "재검사 완료" if all(r.get("can_sanitize") for r in results) else "전달 보류",
                    "출처 연결" if demo["rag"].get("document_id") else "UNKNOWN",
                    str(sum(t.get("guard",{}).get("verdict")=="BLOCK" for t in demo["rag"].get("trace",[])))+"개 제안 차단", str(len(demo["audit"]))+"건 감사 기록"]
    steps = ["입력 감지","시그니처·다국어","DLP·무해화","RAG 출처","행동·피싱 통제","감사·재현"]
    with st.container(key="expert_paper"):
        st.markdown('<div class="hero"><div><h1>전 주기 검역</h1><p>같은 데모 세션의 검역 결과와 단계별 근거를 확인합니다.</p></div></div>', unsafe_allow_html=True)
        st.markdown('<div class="lifecycle">'+''.join(f'<div class="life-step {"waiting" if not demo else ""}"><div class="life-top"><span class="life-num">{i:02}</span>{esc(name)}</div><div class="life-state">{esc(state)}</div></div>' for i,(name,state) in enumerate(zip(steps,progress),1))+'</div>',unsafe_allow_html=True)
        counts = metric_counts(st.session_state.scan_registry,st.session_state.trace_registry)
        for col,label,key in zip(st.columns(4),["전체 검역 건수","파일 구조 이상","DLP 마스킹","후속 행동 차단"],["scans","structure","dlp","actions"]):
            col.metric(label,counts[key])
        subtitle = "동일 데모 세션: "+demo["demo_session_id"] if demo else "데모 시나리오를 실행하면 네 모듈의 실제 결과가 함께 표시됩니다."
        st.markdown('<div class="section-head"><div><h2>전 주기 보안 검역</h2><p>'+esc(subtitle)+'</p></div><span class="session-tag">PAPER / FIG. 4</span></div>',unsafe_allow_html=True)
        st.markdown(overview_markup(demo, demo.get("file_bytes") if demo else None),unsafe_allow_html=True)
        st.caption("검사 범위 내 판정 · 점수는 확률이 아닙니다. 원문·파일의 자동 전달은 하지 않습니다.")


def render_inspector(result):
    st.markdown("#### 검사 결과")
    if not result:
        st.markdown(empty_evidence_markup(), unsafe_allow_html=True)
        st.caption("입력이나 정책 변경 후에는 재검사가 필요합니다.")
        return
    labels={"ALLOW":"검사 범위 내 위협 미탐지","SANITIZE":"정제 결과 준비 완료","REVIEW":"자동 정제 보류 · 검토 필요","BLOCK":"정책상 차단","ERROR":"검사 오류 · 전달 보류"}
    verdict=result.get("verdict","ERROR")
    tone="success" if verdict=="ALLOW" else "info" if verdict=="SANITIZE" else "warning" if verdict=="REVIEW" else "error"
    getattr(st,tone)(labels.get(verdict,labels["ERROR"]))
    findings=result.get("findings",[])
    st.caption(f"탐지 {len(findings)}건 · {result.get('elapsed_ms',0):.1f} ms")
    if result.get("scan_id") in st.session_state.scan_registry:
        st.button("보고서와 대화 열기", key="expert_open_report", type="primary", width="stretch",
                  on_click=open_report, args=(result["scan_id"],))
    for index,finding in enumerate(findings[:4],1):
        with st.expander(f"{index:02} · {location_label(finding.get('location',{}))}", expanded=index==1):
            st.text(finding.get("explanation", "검사 근거를 확인해 주세요."))
            for signal in privacy_signal_labels(finding):st.caption(signal)
            st.caption(finding.get("rule_id", ""))
    if len(findings)>4:st.caption(f"나머지 {len(findings)-4}개 근거는 보고서에서 확인하세요.")
    if not findings:st.caption("지원 규칙에서 탐지된 근거가 없습니다. 모든 위험이 확인된 결과는 아닙니다.")
    with st.expander("검사 범위"):
        states={"PASS":"완료","DETECTED":"탐지됨","BLOCKED":"차단","SKIPPED":"미검사","ERROR":"미완료"}
        for key,label in [("A","파일 구조"),("B","은닉 지시"),("C","민감정보"),("D","문서 출처"),("E","행동·URL")]:
            stage=result.get("stages",{}).get(key,{})
            st.caption(label+" · "+states.get(stage.get("status"),"미검사"))
        st.caption("판정은 기록된 검사 범위에 대한 결과이며 실행·반출 권한을 부여하지 않습니다.")


def render_reports():
    from ai_shield.ui.report_workspace import render_report_workspace
    rows=list(reversed(list(st.session_state.scan_registry.values())))
    if not rows:
        st.info("검사 결과가 없습니다. 검사 완료 후 보고서를 확인할 수 있습니다.")
        return None
    lookup={row["scan_id"]:row for row in rows}
    if st.session_state.get("expert_report_selection") not in lookup:
        st.session_state.expert_report_selection=rows[0]["scan_id"]
    labels={"ALLOW":"미탐지","SANITIZE":"정제","REVIEW":"검토 보류","BLOCK":"차단","ERROR":"검사 미완료"}
    selected=st.selectbox("결과 선택",list(lookup),key="expert_report_selection",
                          format_func=lambda sid:labels.get(lookup[sid].get("verdict"),"검사")+" · "+str(lookup[sid].get("input_sha256",""))[:10])
    result=lookup[selected]
    current=st.session_state.scan_policy_fingerprints.get(selected)==policy_fingerprint(policy)
    with st.container(key="expert_report_area"):
        render_report_workspace(result,policy,key="expert_scan",current=current)
    return result if current else None


st.markdown(CSS, unsafe_allow_html=True)
st.markdown(workspace_css(st.session_state.get("ui_theme","light")), unsafe_allow_html=True)
capture,privacy=render_controls()
if capture:
    render_paper()
else:
    with st.container(key="expert_console"):
        rail, workarea, evidence = st.columns([0.8,3.1,1.3],gap="large")
        with rail, st.container(key="expert_rail"):
            st.markdown(rail_brand_markup(),unsafe_allow_html=True)
            st.radio("검사 도구",list(TOOLS),key="expert_tool_choice",on_change=choose_tool,label_visibility="collapsed")
            st.caption("이 PC에서 검사")
            st.caption("원문은 세션에서 처리")
        tool=st.session_state.expert_tool
        current=None
        with workarea, st.container(key="expert_workarea"):
            title,description=TOOLS[tool]
            st.markdown(tool_heading_markup(title,description,tool),unsafe_allow_html=True)
            if tool=="문맥 검사":
                render_context_workbench(policy,collect,compact=True)
                snapshot=st.session_state.get("context_scan")
                if snapshot and snapshot.get("fingerprint")==review_fingerprint(st.session_state.get("context_document",""),policy):
                    current=snapshot["result"]
            elif tool=="민감정보 검사":current=render_text_tool(policy,collect,privacy=privacy)
            elif tool=="파일 검사":current=render_file_tool(policy,collect,privacy=privacy)
            elif tool=="문서·행동 검사":current=render_rag_tool(policy,collect)
            elif tool=="URL 검사":current=render_url_tool(policy,collect)
            elif tool=="검사 기록":current=render_audit_tool(policy)
            else:current=render_reports()
        with evidence, st.container(key="expert_evidence"):
            if tool != "결과 보고서":
                render_inspector(current)
