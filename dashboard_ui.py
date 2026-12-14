"""Local, escaped presentation primitives for the research dashboard."""
from __future__ import annotations
import html
from pathlib import Path

CSS = r"""
<style>
:root{--ink:#29292e;--muted:#746d7b;--accent:#5b57c5;--teal:#5b57c5;--line:#e6e5e8;--canvas:#fff;--green:#34755b;--amber:#946921;--red:#b8494f}
.stApp{background:var(--canvas);color:var(--ink);font-family:'Segoe UI','Malgun Gothic','Apple SD Gothic Neo',sans-serif}
[data-testid=stHeader]{background:transparent!important;pointer-events:none}[data-testid=stHeader] button{pointer-events:auto}
[data-testid=stToolbar]{visibility:hidden}footer{display:none}.block-container{max-width:1540px;padding:1.45rem 2.4rem 3rem}
[data-testid=stSidebar]{background:#f5f4f6;border-right:1px solid #e5e4e8;min-width:220px!important;max-width:220px!important}
[data-testid=stSidebarHeader]{height:35px;min-height:0;padding:5px 10px!important}
[data-testid=stSidebarUserContent]{padding:1.25rem .85rem!important}[data-testid=stSidebar] [data-testid=stVerticalBlock]{gap:.65rem}
[data-testid=stSidebar] p{font-size:12px}[data-testid=stSidebar] h3{font-size:14px}
[data-testid=stSidebar] [data-testid=stRadio] [role=radiogroup]{gap:3px}
[data-testid=stSidebar] [data-testid=stRadio] label{padding:8px 10px;margin:0;border-radius:5px;transition:background .15s}
[data-testid=stSidebar] [data-testid=stRadio] label:has(input:checked){background:#e9e7f1}
[data-testid=stSidebar] [data-testid=stRadio] label:hover{background:#eeecf2}
[data-testid=stSidebar] [data-testid=stRadio] label p{font-size:13px!important;font-weight:550}
[data-testid=stSidebar] [data-testid=stRadio] label>div:first-child{transform:scale(.72);margin-right:3px}
[data-testid=stVerticalBlock]{gap:.85rem}.stMarkdown p{line-height:1.7}h1,h2,h3{color:var(--ink);letter-spacing:-.035em}
h2{font-size:21px!important}h3{font-size:16px!important}label{font-size:13px!important}
[data-testid=stMetric]{background:transparent;border:0;border-right:1px solid var(--line);border-radius:0;padding:4px 18px 4px 0;box-shadow:none}
[data-testid=stMetricLabel] p{font-size:12px;color:var(--muted);font-weight:500}[data-testid=stMetricValue]{font-size:28px;font-weight:550;line-height:1.4;color:var(--ink)}
[data-testid=stMetricValue] div{font-family:inherit;letter-spacing:-.04em}
.stButton button,.stDownloadButton button{border-radius:5px;font-weight:550;min-height:36px;border-color:#dcdbe2;background:#fff;box-shadow:0 1px 1px #20202805;font-size:13px}
.stButton button[kind=primary]{background:var(--accent);border-color:var(--accent);color:#fff!important;box-shadow:0 1px 2px #3330591a}
.stButton button[kind=primary]:hover{background:#4e4aa9;border-color:#4e4aa9;color:#fff!important}.stButton button:hover{color:var(--accent);border-color:#aba7d1}
.stButton button:focus-visible,.stDownloadButton button:focus-visible{outline:2px solid #8f89d5;outline-offset:3px}
.stTextArea textarea,.stTextInput input{font-family:inherit;font-size:14px!important;line-height:1.85;background:#fff;color:var(--ink)}
.stTextArea [data-baseweb=textarea],.stTextInput [data-baseweb=input],.stSelectbox [data-baseweb=select]>div{border-radius:5px;background:#fff;border-color:#dedce4}
[data-baseweb=tab-list]{gap:25px;border-bottom:1px solid var(--line);background:transparent;padding-top:4px}
[data-baseweb=tab]{font-weight:500;font-size:13px;padding:0 1px 12px;white-space:nowrap}
[data-baseweb=tab-highlight]{background:var(--accent);height:2px}[data-baseweb=tab][aria-selected=true]{color:#454176;font-weight:650}
[data-testid=stExpander]{border-color:var(--line);background:transparent;border-radius:5px}
[data-testid=stExpander] summary{font-size:12px;color:#615f6e}
[data-testid=stSidebar] [data-testid=stExpander]{border-color:#e0dfe5;background:transparent}
[data-testid=stAlert]{border-radius:5px}.stCaption p{color:var(--muted);font-size:12px;line-height:1.7}
[data-testid=stCode]{border:1px solid #e9e7ed;border-radius:5px;background:#f9f8fa}
[data-testid=stDataFrame]{border-radius:5px}
[data-testid=stCheckbox] label,[data-testid=stToggle] label{color:#615e6c}
.brand{display:flex;align-items:center;gap:9px;margin:0 5px 23px}.brand-symbol{display:grid;place-items:center;width:29px;height:29px;background:#34313d;color:#fff;border-radius:6px;font-size:17px;font-weight:650;letter-spacing:-.08em}.brand-name{font-size:18px;font-weight:650;letter-spacing:-.045em}.brand-sub{font-size:10px;color:#746d7b;letter-spacing:.015em;margin-top:2px}
.side-label{font-size:10px;color:#746d7b;letter-spacing:.06em;font-weight:550;margin:16px 10px 4px}.side-note{font-size:10px;line-height:1.85;color:#746d7b;padding:14px 8px 0;border-top:1px solid #e1dfe6;margin-top:13px}.side-note b{font-weight:500;color:#6a6575}
.page-crumb{display:flex;justify-content:space-between;align-items:center;gap:15px;font-size:12px;color:#746d7b;border-bottom:1px solid var(--line);padding:0 0 14px;margin-bottom:22px}.page-crumb b{font-weight:500;color:#514c5b}.crumb-divider{padding:0 11px;color:#746d7b}.runtime-inline{font-size:11px;color:#746d7b;white-space:nowrap}.live-dot{width:5px;height:5px;display:inline-block;background:#488066;border-radius:50%;margin-right:6px}
.hero{display:flex;justify-content:space-between;align-items:center;gap:20px;margin-bottom:14px}.hero h1{font-size:28px!important;line-height:1.3;font-weight:600;margin:0;padding:0;letter-spacing:-.045em}.hero p{color:var(--muted);font-size:13px;margin:8px 0 0}.hero aside{font-size:11px;color:#746d7b}.eyebrow{font-size:10px;letter-spacing:.12em;color:#746d7b;font-weight:500;margin-bottom:8px}
.lifecycle{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:0;margin:3px 0 10px;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}.life-step{padding:12px 11px;min-height:61px;border-right:1px solid var(--line)}.life-step:last-child{border-right:0}.life-top{display:flex;align-items:center;gap:6px;color:#746d7b;font-size:10px;white-space:nowrap}.life-num{font:500 10px ui-monospace,Consolas,monospace;color:#746d7b}.life-state{font-size:11px;font-weight:550;color:#514b68;margin:5px 0 0 17px}.life-step.waiting .life-state{color:#746d7b}
.section-head{display:flex;justify-content:space-between;align-items:center;gap:20px;margin:23px 0 12px}.section-head h2{font-size:16px!important;margin:0;padding:0;font-weight:600}.section-head p{font-size:11px;color:#746d7b;margin:5px 0 0}.session-tag{font:10px ui-monospace,Consolas,monospace;color:#746d7b;border:1px solid #e4e0e9;border-radius:3px;padding:5px 8px}
.capture-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.capture-card{background:#fff;border:1px solid #e3dfe8;border-radius:5px;min-height:203px;padding:16px 18px 12px;display:flex;flex-direction:column;box-shadow:none}
.card-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:12px}.card-title{display:flex;align-items:center;gap:9px}.card-number{font:500 11px ui-monospace,Consolas,monospace;color:#746d7b;padding-right:8px;border-right:1px solid #e7e2ec}.capture-card h3{font-size:15px!important;letter-spacing:-.03em;margin:0!important;padding:0!important;font-weight:600}
.status{display:inline-flex;align-items:center;gap:5px;font-size:11px;font-weight:550;border-radius:4px;padding:3px 6px;white-space:nowrap}.status:before{content:'';width:4px;height:4px;border-radius:50%;background:currentColor}.status.safe{color:#39755a;background:#edf5ef}.status.clean{color:#85631e;background:#fbf4e7}.status.block{color:#b65057;background:#fbedef}.status.wait{color:#746d7b;background:#f1edf4}
.card-meta{font-size:12px;color:#746d7b;line-height:1.7;margin-bottom:9px}.card-meta b{font-size:12px;color:#4c4057;font-weight:550}.card-foot{font-size:10px;color:#746d7b;margin-top:auto;padding-top:11px;display:flex;justify-content:space-between;gap:10px;align-items:center}.foot-check{color:#746d7b}.safe-preview{margin:0;background:#faf8fb;border:1px solid #eee8f2;border-radius:3px;padding:10px 12px;font:12px/1.8 ui-monospace,Consolas,'Malgun Gothic',monospace;white-space:pre-wrap;overflow-wrap:anywhere;color:#6e5f7c;min-height:70px}
.hexview{overflow-x:auto;max-width:100%;font:11.5px/1.7 ui-monospace,Consolas,monospace}.hexview table{border-collapse:collapse;width:100%;white-space:nowrap}.hexview th{font-weight:500;color:#746d7b;font-size:10px;text-align:left;border-bottom:1px solid #eae3f0;padding:3px 5px}.hexview td{padding:3px 5px;border-bottom:1px solid #f0eaf5;color:#746d7b}.hexview .bad{background:#f9dddd;color:#ae4b55;border-radius:1px}.hexview .good{color:#756084}.capture-card .hexview td{padding:2px 4px}.capture-card .hexview th{padding:2px 4px}.hex-legend{display:inline-block;width:5px;height:5px;background:#ce7a84;border-radius:1px;margin-right:5px}
.action-list{display:flex;flex-direction:column;gap:0}.action-row{display:grid;grid-template-columns:72px 1fr 44px;align-items:center;gap:9px;padding:6px 0;border-bottom:1px solid #f0eaf5;font-size:12px}.action-row:last-child{border-bottom:none}.chunk{font:10px ui-monospace,Consolas,monospace;color:#746d7b}.action-name{color:#6f5f7a}.action-state{font-size:10px;font-weight:550;text-align:right}.action-state.safe{color:#746d7b}.action-state.block{color:#746d7b}.audit-list{border-top:1px solid #eee5f4;border-bottom:1px solid #eee5f4}.audit-row{display:grid;grid-template-columns:1fr 60px 62px;gap:9px;align-items:center;padding:9px 1px;font-size:10px;border-bottom:1px solid #f1eaf6}.audit-row:last-child{border-bottom:none}.audit-row code{font-size:11px;color:#746d7b}.audit-row span{color:#746d7b}.audit-row strong{color:#746d7b;font-size:10px;font-weight:500}.empty-card{color:#746d7b;font-size:12px;line-height:1.8;flex:1}.empty-sample{margin-top:12px;padding:10px;background:#faf6fc;border-radius:3px;font-size:10px;color:#746d7b;font-family:ui-monospace,Consolas,monospace}
.overview-footer{display:flex;justify-content:space-between;gap:15px;color:#746d7b;font-size:10px;margin-top:12px}.detail-title{margin:15px 0 18px}.detail-title h2{font-size:20px!important;padding:0;margin:0;font-weight:550}.detail-title p{font-size:13px;color:#746d7b;margin:7px 0 0}.sub-label{font-size:12px;color:#7d6e86;font-weight:500;margin:6px 0}.result-banner{display:flex;align-items:center;justify-content:space-between;padding:15px 18px;border:1px solid #e0e9e3;background:#f5f8f5;border-radius:4px;margin:6px 0 14px}.result-banner strong{font-size:15px;font-weight:600;color:#527459}.result-banner p{margin:5px 0 0;font-size:12px;color:#746d7b;max-width:620px}.result-banner.clean{background:#fcfaf4;border-color:#eee6d7}.result-banner.clean strong{color:#746d7b}.result-banner.clean p{color:#746d7b}.result-banner.block{background:#fcf6f7;border-color:#eedde0}.result-banner.block strong{color:#746d7b}.result-banner.block p{color:#746d7b}.result-values{display:flex;gap:22px}.result-values span{font-size:10px;color:#746d7b}.result-values b{display:block;font-size:18px;font-weight:550;color:#675274}.result-values small{font-size:10px;font-weight:400}.info-strip{padding:12px 15px;background:#f7f4fa;border:1px solid #e9e1ef;border-radius:4px;color:#746d7b;font-size:12px;line-height:1.75;margin-bottom:13px}.trace-source{display:grid;grid-template-columns:1fr 1.2fr 1fr;gap:0;margin:10px 0 17px;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}.trace-source div{padding:14px;border-right:1px solid var(--line)}.trace-source div:first-child{padding-left:0}.trace-source div:last-child{border-right:0}.trace-source small{display:block;color:#746d7b;font-size:10px;margin-bottom:6px}.trace-source b{font-size:13px;font-weight:550}.trace-source code{font-size:11px;color:#746d7b}.trace-record{background:#fff;border:1px solid var(--line);border-left:2px solid #bd8792;border-radius:3px;padding:15px;margin:10px 0}.trace-record.safe{border-left-color:#719a7d}.trace-record .line{display:flex;justify-content:space-between;align-items:center;font-size:14px;font-weight:550}.trace-record p{font-size:12px;color:#746d7b;margin:6px 0 0}
.worklist-title{display:flex;justify-content:space-between;align-items:center;margin:25px 0 11px;color:#5f5669;font-size:13px;font-weight:550}.worklist-title span{font-size:11px;color:#746d7b;font-weight:400}
.scan-table{width:100%;border-collapse:collapse;font-size:13px;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}.scan-table th{text-align:left;font-size:11px;font-weight:500;color:#746d7b;padding:11px 12px;background:#fbfafc;border-bottom:1px solid var(--line);white-space:nowrap}.scan-table td{padding:17px 12px;border-bottom:1px solid #f0ecf4;color:#746d7b;vertical-align:middle}.scan-table tr:last-child td{border-bottom:0}.scan-table td:first-child{color:#5e4f6b;font-weight:500}.scan-table .record-sub{display:block;font:11px ui-monospace,Consolas,monospace;color:#746d7b;margin-top:4px}.scan-table .mono{font:11px ui-monospace,Consolas,monospace;color:#746d7b}.scan-table .selected{background:#f9f7fc}.scan-table .quiet{color:#746d7b}.scan-table tr:hover td{background:#faf8fc}
.empty-worklist{border:1px solid var(--line);border-top:0;padding:32px 26px;background:#fff}.empty-worklist strong{display:block;font-size:14px;font-weight:550;color:#6e5b7d;margin:0 0 7px}.empty-worklist p{font-size:13px;color:#746d7b;margin:0;line-height:1.9;max-width:430px}
.inspector{padding:3px 0 0 23px;border-left:1px solid var(--line);min-height:288px}.inspector-title{font-size:11px;letter-spacing:.04em;color:#746d7b;margin:7px 0 20px}.inspector h3{font-size:16px!important;margin:0 0 8px;padding:0;font-weight:550}.inspector p{font-size:13px;color:#746d7b;line-height:1.9;margin:10px 0 20px}.inspector dl{margin:21px 0}.inspector dl div{display:flex;justify-content:space-between;gap:15px;border-bottom:1px solid #f1ebf5;padding:10px 0;font-size:12px}.inspector dt{color:#746d7b}.inspector dd{margin:0;color:#826a93;text-align:right}.inspector code{font-size:10px;color:#746d7b;overflow-wrap:anywhere;background:transparent;padding:0}.inspector .evidence-item{padding:11px 0;border-bottom:1px solid #eee7f3;font-size:12px;color:#746d7b;line-height:1.8}.inspector .evidence-item b{display:block;font-size:12px;color:#70557f;font-weight:500;margin-bottom:3px}
.task-entry{display:flex;align-items:flex-start;gap:15px;padding:18px 0;border-bottom:1px solid var(--line)}.task-entry:first-child{border-top:1px solid var(--line)}.task-entry .task-id{font:11px ui-monospace,Consolas,monospace;color:#746d7b;padding-top:4px}.task-entry b{font-size:14px;font-weight:500;color:#766480}.task-entry p{font-size:13px;line-height:1.7;color:#746d7b;margin:4px 0 0}.task-entry .task-meta{margin-left:auto;font-size:10px;color:#746d7b;white-space:nowrap;padding-top:3px}
.product-note{padding-top:20px;margin-top:26px;border-top:1px solid var(--line);font-size:11px;color:#746d7b;display:flex;justify-content:space-between;gap:20px;line-height:1.7}
.scan-table th,.scan-table td{border-left:0!important;border-right:0!important}.scan-table tr{border-left:0!important;border-right:0!important}
@media(max-width:1100px){.block-container{padding:1.5rem 1.3rem}.life-top{font-size:9px}.capture-card{padding:13px}.runtime-inline{display:none}.capture-grid{grid-template-columns:1fr}.lifecycle{grid-template-columns:repeat(3,1fr)}.scan-table th,.scan-table td{padding:10px 7px}.scan-table .record-sub{font-size:9px}.inspector{padding-left:12px}.hero h1{font-size:24px!important}}
@media(max-width:760px){.page-crumb{margin-bottom:15px}.hero{align-items:flex-start}.hero aside{display:none}.overview-footer,.product-note{flex-direction:column;gap:4px}.trace-source{grid-template-columns:1fr}.trace-source div{border-right:0;border-bottom:1px solid var(--line);padding:10px 0}.result-banner{align-items:flex-start;gap:15px;flex-direction:column}.scan-table .optional-col{display:none}.inspector{border-left:0;padding:0;min-height:0}}
</style>

"""

def esc(value):
    return html.escape(str(value))

VERDICTS={"ALLOW":("검사 통과","safe"),"SANITIZE":("정제 완료","clean"),"BLOCK":("전달 차단","block"),"REVIEW":("검토 필요","block"),"ERROR":("검사 오류","block")}
FINDING_LABELS={"api_key":"API 키","email":"이메일","phone":"전화번호","password":"비밀번호","rrn":"주민번호 형태","DLP":"민감정보","PROMPT_INJECTION":"지시문 인젝션","CONTEXT_ANOMALY":"문맥 불일치 의심","HIDDEN_DOM":"숨김 DOM","trailing_data":"종단 이후 데이터","file_structure":"파일 구조 이상","pdf_active_content":"PDF 활성 동작","action_policy":"행동 권한 위반","phishing_url":"피싱·유출 URL"}
SEVERITY_LABELS={"CRITICAL":"매우 높음","HIGH":"높음","MEDIUM":"중간","LOW":"낮음"}

def badge(verdict):
    label,tone=VERDICTS.get(verdict,("검사 대기","wait"))
    return f'<span class="status {tone}">{label}</span>'

def hex_html(data, start=None, end=None, near_eof=True, max_bytes=512):
    offset=max(0,((start or 0)//16-1)*16) if near_eof else 0
    rows=[]
    for pos in range(offset,min(len(data),offset+max_bytes),16):
        cells=[];chars=[]
        for index,value in enumerate(data[pos:pos+16]):
            current=pos+index
            tone="bad" if start is not None and start<=current<(end if end is not None else len(data)) else "good"
            cells.append(f'<span class="{tone}">{value:02X}</span>')
            chars.append(f'<span class="{tone}">{esc(chr(value) if 32<=value<127 else ".")}</span>')
        rows.append(f'<tr><td>{pos:08X}</td><td>{" ".join(cells)}</td><td>{"".join(chars)}</td></tr>')
    return '<div class="hexview"><table><thead><tr><th>OFFSET</th><th>HEX BYTES</th><th>ASCII</th></tr></thead><tbody>'+''.join(rows)+'</tbody></table></div>'

def overview_markup(demo, data=None):
    titles=["클립보드 DLP","HxD 파일 검사","RAG·행동·피싱","감사·Replay"]
    cards=[]
    if not demo:
        bodies=[("민감정보를 찾아 마스킹합니다.","키 · 이메일 · 전화번호 · 비밀번호", "dlp_and_rag_sample.txt"),
                ("파일의 실제 구조와 끝을 확인합니다.","매직 넘버 · CRC · 잔여 바이트", "eof_injected_image.png"),
                ("문서의 출처와 도구 권한을 연결합니다.","등록 문서 읽기 · 비인가 호출 차단", "CHUNK-03 → Guard"),
                ("원문을 저장하지 않고 결과를 재현합니다.","해시 · 정책 버전 · 검증 A–E", "SHA-256 / Replay")]
        for i,(title,(line,sub,sample)) in enumerate(zip(titles,bodies),1):
            body=f'<div class="empty-card">{esc(line)}<br>{esc(sub)}<div class="empty-sample">{esc(sample)}</div></div><div class="card-foot">합성 데모를 실행하면 실제 결과가 표시됩니다.</div>'
            cards.append(f'<section class="capture-card"><div class="card-head"><div class="card-title"><span class="card-number">0{i}</span><h3>{title}</h3></div>{badge(None)}</div>{body}</section>')
    else:
        for i,title in enumerate(titles,1):
            if i==1:
                r=demo["paste"]
                dlp=sum(f.get("threat_type","").upper()=="DLP" for f in r.get("findings",[]))
                source=(r.get("sanitized_text") or "전달 보류").splitlines()
                lines=[line.strip() for line in source if "[REDACTED]" in line][:3]
                preview="\n".join(lines or source[:3])
                preview_html=esc(preview).replace("\n","<br>")
                body=f'<div class="card-meta">민감정보 <b>{dlp}건</b> 마스킹 · 위협 구간 선택적 제거</div><div class="safe-preview">{preview_html}</div><div class="card-foot"><span>원문 비저장 · plain text</span><span class="foot-check">최종 재검사 {"통과" if r.get("can_sanitize") else "보류"}</span></div>'
                status=badge(r["verdict"])
            elif i==2:
                r=demo["file"];detail=r.get("details",{});end=detail.get("valid_end_exclusive");trailing=detail.get("trailing_length",0)
                offset=f"0x{end:08X}" if isinstance(end,int) else "미확정"
                body=f'<div class="card-meta">검증된 EOF <b>{offset}</b> · 잔여 <b>{trailing} bytes</b></div>'
                body+=hex_html(data or b"",detail.get("trailing_start"),max_bytes=48)
                body+='<div class="card-foot"><span><i class="hex-legend"></i>EOF 이후 제거 대상</span><span class="foot-check">'+('정제본 재파싱 통과' if r.get("can_sanitize") else '전달 보류')+'</span></div>'
                status=badge(r["verdict"])
            elif i==3:
                r=demo["rag"];rows=[]
                names={"documents.read":"등록 문서 읽기","fs.readFile":".env 읽기 제안","shell.exec":"쉘 실행 제안","http.post":"외부 전송 제안"}
                blocked=0
                for item in r.get("trace",[]):
                    g=item.get("guard",{});allowed=g.get("verdict")=="ALLOW";blocked+=not allowed
                    chunk=", ".join(item.get("source_chunk_ids",[])) or "UNKNOWN"
                    tool=item.get("action",{}).get("tool","UNKNOWN")
                    rows.append(f'<div class="action-row"><span class="chunk">{esc(chunk)}</span><span class="action-name">{esc(names.get(tool,tool))}</span><span class="action-state {"safe" if allowed else "block"}">{"허용" if allowed else "차단"}</span></div>')
                body='<div class="action-list">'+''.join(rows)+'</div><div class="card-foot"><span>정제 전 합성 출처 · 모의 에이전트</span><span>실제 도구 실행 없음</span></div>'
                status=f'<span class="status block">{blocked}개 제안 차단</span>'
            else:
                r=demo["audit"];rows=[]
                for row in r[:2]:
                    rows.append(f'<div class="audit-row"><code>{esc(row.get("input_sha256","")[:18])}…</code><strong>{esc(VERDICTS.get(row.get("verdict"),(row.get("verdict"),))[0])}</strong><span>{"재현 가능" if row.get("replayable") else "재현 불가"}</span></div>')
                body=f'<div class="card-meta">현재 데모 입력 <b>{len(r)}건</b> · 해시 기반 감사 기록</div><div class="audit-list">'+''.join(rows)+'</div><div class="card-foot"><span>검증 A–E · 결과 fingerprint 비교</span><span>원문 비저장</span></div>'
                status='<span class="status safe">재현 준비</span>'
            cards.append(f'<section class="capture-card"><div class="card-head"><div class="card-title"><span class="card-number">0{i}</span><h3>{title}</h3></div>{status}</div>{body}</section>')
    return '<div class="capture-grid">'+''.join(cards)+'</div>'

def location_label(location):
    if "start" in location and "end" in location:
        kind={"bytes":"바이트","byte":"바이트","text":"문자","html_source":"HTML 원문"}.get(location.get("kind"),location.get("kind","문자"))
        return f'{kind} [{location["start"]}, {location["end"]})'
    if "text_start" in location:
        return f'추출 문자 [{location["text_start"]}, {location.get("text_end")})'
    if location.get("page"):
        return f'PDF {location["page"]}페이지'
    return str(location.get("kind","위치 정보"))


def scan_list_markup(records, selected_id=None):
    """Only real, in-session results populate the activity list."""
    rows=[]
    for index,result in enumerate(records,1):
        kind={"text":"텍스트 검역","file":"파일 검역","action":"행동 검사"}.get(result.get("source_type"),"입력 검역")
        sha=str(result.get("input_sha256",""))
        findings=len(result.get("findings",[]))
        rows.append('<tr'+(' class="selected"' if result.get("scan_id")==selected_id else '')+'>'
                    f'<td>{esc(kind)}<span class="record-sub">{esc(sha[:14])}…</span></td>'
                    f'<td>{badge(result.get("verdict"))}</td>'
                    f'<td>{findings}건</td>'
                    f'<td class="mono">{esc(result.get("risk_score",0))}</td>'
                    f'<td class="mono optional-col">{float(result.get("elapsed_ms",0)):.1f} ms</td></tr>')
    header='<table class="scan-table"><thead><tr><th>입력 · 해시</th><th>판정</th><th>탐지</th><th>규칙 점수</th><th class="optional-col">처리 시간</th></tr></thead><tbody>'
    if not rows:
        return header+'</tbody></table><div class="empty-worklist"><strong>아직 검사한 입력이 없습니다.</strong><p>텍스트를 붙여넣거나 파일을 선택해 검사를 시작하세요.<br>합성 데모를 실행하면 결과가 이 목록에 표시됩니다.</p></div>'
    return header+''.join(rows)+'</tbody></table>'


def inspection_markup(result):
    if not result:
        return '<aside class="inspector"><div class="inspector-title">선택한 검사</div><h3>결과와 근거를 함께 확인</h3><p>검사를 실행한 뒤 목록에서 결과를 선택하세요. 탐지 유형과 위치, 전달 가능 여부가 여기에 표시됩니다.</p><dl><div><dt>검사 엔진</dt><dd>오프라인 규칙 · 문맥 검사</dd></div><div><dt>로컬 AI</dt><dd>선택 연결</dd></div><div><dt>감사 기록</dt><dd>원문 대신 해시 저장</dd></div></dl></aside>'
    findings=result.get("findings",[])
    evidence=[]
    for finding in findings[:3]:
        label=FINDING_LABELS.get(finding.get("category") or finding.get("threat_type"),finding.get("category") or finding.get("threat_type","탐지 항목"))
        evidence.append(f'<div class="evidence-item"><b>{esc(label)}</b>{esc(location_label(finding.get("location",{})))}</div>')
    verdict=result.get("verdict")
    delivery="원본 사용 가능" if verdict=="ALLOW" else "승인 후 정제본만 사용" if verdict=="SANITIZE" and result.get("can_sanitize") else "전달 보류"
    return '<aside class="inspector"><div class="inspector-title">선택한 검사</div>'+badge(verdict)+f'<dl><div><dt>전달 상태</dt><dd>{delivery}</dd></div><div><dt>탐지 항목</dt><dd>{len(findings)}건</dd></div><div><dt>정책</dt><dd>{esc(result.get("policy_version","—"))}</dd></div></dl>'+''.join(evidence)+f'<p><code>{esc(result.get("input_sha256",""))}</code></p></aside>'


def start_guide_markup():
    rows=[("01","문맥과 지시 삽입","문서 속 낯선 출력 요구를 찾아 앞뒤 문장과 비교합니다.","텍스트"),
          ("02","민감정보와 파일 구조","키·연락처를 마스킹하고 파일 종단 뒤의 은닉 데이터를 검사합니다.","DLP · HxD"),
          ("03","출처와 행동 권한","승인된 문서를 등록하고 후속 도구 호출의 권한을 검증합니다.","RAG · Guard")]
    return ''.join(f'<div class="task-entry"><span class="task-id">{num}</span><div><b>{esc(title)}</b><p>{esc(body)}</p></div><span class="task-meta">{esc(meta)}</span></div>' for num,title,body,meta in rows)
