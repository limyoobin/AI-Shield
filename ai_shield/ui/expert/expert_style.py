"""Forest workspace presentation: tool rail, focused work and current evidence."""
from html import escape
from urllib.parse import quote

_ICONS = (
    '<path d="M5 4h14v16H5zM8 8h8M8 12h8M8 16h5"/>',
    '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/>',
    '<path d="M14 3H6v18h12V7l-4-4ZM14 3v5h4M9 12h6M9 16h4"/>',
    '<rect x="3" y="4" width="7" height="6" rx="1"/><rect x="14" y="14" width="7" height="6" rx="1"/><path d="M6 10v7h8M10 7h8v7"/>',
    '<path d="m10 13 4-4M9 15l-2 2a3.5 3.5 0 0 1-5-5l5-5a3.5 3.5 0 0 1 5 0M15 9l2-2a3.5 3.5 0 0 1 5 5l-5 5a3.5 3.5 0 0 1-5 0" transform="translate(-1 -1)"/>',
    '<path d="M4 8a8 8 0 1 1-1 7M4 3v5H0M12 7v5l3 2"/>',
    '<path d="M5 3h14v18H5zM8 8h8M8 12h5M8 16h7"/>',
)


def workspace_css(theme):
    aliases = (("bg","canvas"),("panel","panel"),("soft","panel-soft"),("ink","ink"),("muted","muted"),("line","line"),("nav","blue"),("selected","selected"))
    variables = ";".join("--console-"+a+":var(--ui-"+b+")" for a,b in aliases)
    icons=[]
    for index,path in enumerate(_ICONS,1):
        svg='<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'+path+'</svg>'
        icons.append(f'.st-key-expert_rail [role=radiogroup] label:has(input[value="{index-1}"])::before{{mask-image:url("data:image/svg+xml,{quote(svg)}");-webkit-mask-image:url("data:image/svg+xml,{quote(svg)}")}}')
    return "<style>:root{"+variables+"}"+"".join(icons)+r"""
.stApp:has(.st-key-expert_controls) [data-testid=stSidebar],.stApp:has(.st-key-expert_controls) [data-testid=stSidebarCollapsedControl]{display:none!important}
.stApp:has(.st-key-expert_controls) [data-testid=stMain]{margin-left:0!important;width:100%!important;max-width:100%!important}
.stApp:has(.st-key-expert_controls) .block-container{max-width:1560px;padding-left:32px;padding-right:32px;padding-bottom:48px}
.st-key-expert_controls{padding:4px 0 19px;min-width:0}
.st-key-expert_controls [data-testid=stHorizontalBlock]{align-items:center;gap:10px!important}
.st-key-expert_controls [data-testid=stVerticalBlock]{gap:0!important}
.st-key-expert_controls [data-testid=stColumn]:first-child{flex:1 1 0!important;min-width:150px!important}
.st-key-expert_controls [data-testid=stColumn]:nth-child(2){flex:0 0 152px!important}.st-key-expert_controls [data-testid=stColumn]:nth-child(3),.st-key-expert_controls [data-testid=stColumn]:nth-child(4){flex:0 0 170px!important}
.stApp .st-key-expert_controls .stButton button,.stApp .st-key-expert_controls [data-testid=stPopover] button{min-height:34px!important;border-radius:8px!important;background:transparent!important;color:var(--console-muted)!important;border-color:transparent!important;box-shadow:none!important}
.stApp .st-key-expert_controls .stButton button:hover,.stApp .st-key-expert_controls [data-testid=stPopover] button:hover{background:var(--console-selected)!important;color:var(--console-nav)!important}.stApp .st-key-expert_controls button p{font-size:12px!important;font-weight:500!important}
.console-identity{display:flex;align-items:center;gap:9px;color:var(--console-muted);font-size:12px;line-height:1.7}.console-identity strong{font-weight:600;color:var(--console-ink);font-size:13px}.console-identity span::before{content:"/";padding-right:9px;color:var(--console-line)}
.st-key-expert_console{min-width:0;background:transparent;border:0;border-radius:0;overflow:visible}
.st-key-expert_console [data-testid=stHorizontalBlock]:has(>[data-testid=stColumn] .st-key-expert_rail){align-items:flex-start;gap:24px!important}
.st-key-expert_console [data-testid=stColumn]:has(.st-key-expert_rail){flex:0 0 184px!important;width:184px!important;min-width:184px!important;align-self:stretch;padding:10px 0;background:transparent}
.st-key-expert_console [data-testid=stColumn]:has(.st-key-expert_workarea){flex:1 1 0!important;min-width:0!important;padding:0;border:0}
.st-key-expert_console [data-testid=stColumn]:has(.st-key-expert_evidence){flex:0 0 270px!important;width:270px!important;min-width:0!important;padding:0;border:0}
.st-key-expert_rail{gap:12px!important;min-width:0}.console-rail-brand{padding:1px 12px 15px;margin-bottom:3px}.console-rail-brand strong{display:block;color:var(--console-muted);font-size:11px;font-weight:600;letter-spacing:.025em}.console-rail-brand span{display:none}
.stApp:has(.st-key-expert_console) .st-key-expert_rail [data-testid=stRadio] [role=radiogroup]{display:flex;flex-direction:column;gap:6px!important;margin:0}
.stApp:has(.st-key-expert_console) .st-key-expert_rail [data-testid=stRadio] label{position:relative;display:flex;align-items:center;gap:11px;min-height:44px;padding:11px 12px!important;margin:0!important;width:100%;border:0!important;border-radius:9px!important;background:transparent!important;color:var(--console-muted)!important;box-sizing:border-box;white-space:nowrap}
.st-key-expert_rail [data-testid=stRadio] label::before{content:"";display:block;flex:0 0 17px;width:17px;height:17px;background:currentColor;mask-size:contain;-webkit-mask-size:contain;mask-repeat:no-repeat;-webkit-mask-repeat:no-repeat}
.st-key-expert_rail [data-testid=stRadio] label>div:first-child{display:none!important}.st-key-expert_rail [data-testid=stRadioOption]>div>div:first-child:not([data-testid=stMarkdownContainer]){display:none!important}
.stApp:has(.st-key-expert_console) .st-key-expert_rail [data-testid=stRadio] label p{font-size:13px!important;line-height:22px!important;font-weight:500!important;color:inherit!important}
.stApp:has(.st-key-expert_console) .st-key-expert_rail [data-testid=stRadio] label:has(input:checked){background:var(--console-selected)!important;color:var(--console-nav)!important;box-shadow:none!important}
.stApp:has(.st-key-expert_console) .st-key-expert_rail [data-testid=stRadio] label:hover{background:var(--console-selected)!important}.stApp:has(.st-key-expert_console) .st-key-expert_rail [data-testid=stRadio] label:has(input:checked) p{font-weight:650!important}
.st-key-expert_rail [data-testid=stRadio] label:has(input:focus-visible){outline:2px solid var(--console-nav)!important;outline-offset:2px}.st-key-expert_rail [data-testid=stWidgetLabel]{display:none!important}
.st-key-expert_rail [data-testid=stCaptionContainer] p{font-size:11px!important;line-height:1.8!important;padding:0 12px;color:var(--console-muted)!important}
.st-key-expert_workarea{min-width:0;gap:17px!important;background:var(--console-panel);border:1px solid var(--console-line);border-radius:16px;padding:30px!important;box-shadow:0 3px 18px #173f3504}
.console-tool-heading{margin:0 0 7px;padding:0 0 7px;border:0}.stApp:has(.st-key-expert_console) .console-tool-heading h1{font-size:29px!important;line-height:1.35!important;font-weight:650!important;letter-spacing:-1px!important;color:var(--console-ink)!important;margin:0!important;padding:0!important}
.console-tool-heading p{font-size:14px;line-height:1.8;color:var(--console-muted);margin:10px 0 0;word-break:keep-all;overflow-wrap:anywhere}
.st-key-expert_evidence{min-width:0;gap:14px!important;background:var(--console-soft);border:1px solid var(--console-line);border-radius:16px;padding:23px!important}
.stApp:has(.st-key-expert_console) .st-key-expert_evidence h4{font-size:14px!important;font-weight:650!important;color:var(--console-ink)!important;padding:0!important;margin:0!important;letter-spacing:-.2px}
.st-key-expert_evidence [data-testid=stMarkdownContainer]>p{font-size:13px;line-height:1.8;overflow-wrap:anywhere}
.console-evidence-empty{padding:9px 0 4px;border:0}.console-evidence-symbol{display:grid;place-items:center;width:48px;height:48px;border:1px solid var(--console-line);border-radius:14px;background:var(--console-panel);color:var(--console-nav);margin:0 0 20px}.console-evidence-symbol svg{width:25px;height:25px}
.console-evidence-empty strong{display:block;font-size:15px;line-height:1.6;color:var(--console-ink);font-weight:600}.console-evidence-empty p{font-size:13px;line-height:1.85;color:var(--console-muted);margin:9px 0 0;word-break:keep-all}
.console-evidence-steps{margin:22px 0 0;padding:17px 0 0;border-top:1px solid var(--console-line);display:flex;gap:6px;align-items:center;font-size:11px;color:var(--console-muted)}.console-evidence-steps i{width:14px;height:1px;background:var(--console-line)}
.stApp:has(.st-key-expert_console) h2{font-size:21px!important;color:var(--console-ink)!important}.stApp:has(.st-key-expert_console) h3{font-size:18px!important;color:var(--console-ink)!important}.stApp:has(.st-key-expert_console) h4{font-size:15px!important;color:var(--console-ink)!important}
.stApp:has(.st-key-expert_console) [data-testid=stCaptionContainer]{opacity:1!important}.stApp:has(.st-key-expert_console) [data-testid=stCaptionContainer] p{color:var(--console-muted)!important;font-size:12px!important;line-height:1.8!important}
.stApp:has(.st-key-expert_console) [data-testid=stText],.stApp:has(.st-key-expert_console) [data-testid=stText]>span{color:var(--console-ink)!important;font-family:inherit;font-size:14px;line-height:1.85;white-space:pre-wrap;overflow-wrap:anywhere}
.stApp:has(.st-key-expert_console) [data-testid=stWidgetLabel] p{font-size:13px!important;line-height:1.7;color:var(--console-ink)!important;font-weight:550!important}
.stApp:has(.st-key-expert_console) .stButton button,.stApp:has(.st-key-expert_console) .stDownloadButton button,.stApp:has(.st-key-expert_console) .stFormSubmitButton button{min-height:40px!important;border-radius:9px!important;border-color:var(--console-line)!important;box-shadow:none!important}
.stApp:has(.st-key-expert_console) .stButton button p,.stApp:has(.st-key-expert_console) .stDownloadButton button p,.stApp:has(.st-key-expert_console) .stFormSubmitButton button p{font-size:13px!important;font-weight:550!important}
.stApp:has(.st-key-expert_console) button[kind=primary]{background:var(--ui-primary)!important;border-color:var(--ui-primary)!important;color:#fff!important;padding-left:22px!important;padding-right:22px!important}.stApp:has(.st-key-expert_console) button[kind=primary]:hover{background:var(--ui-hover)!important;border-color:var(--ui-hover)!important}
.stApp:has(.st-key-expert_console) .stTextArea textarea,.stApp:has(.st-key-expert_console) .stTextInput input{font-size:14px!important;line-height:1.85!important}
.stApp:has(.st-key-expert_console) [data-testid=stTextAreaRootElement],.stApp:has(.st-key-expert_console) [data-testid=stTextInputRootElement]{border-radius:10px!important}
.stApp:has(.st-key-expert_console) [data-testid=stExpander]{border-radius:10px!important;border-color:var(--console-line)!important;background:var(--console-panel)!important;box-shadow:none!important}.stApp:has(.st-key-expert_console) [data-testid=stExpander] details,.stApp:has(.st-key-expert_console) [data-testid=stExpander] summary{background:var(--console-panel)!important;color:var(--console-ink)!important;border-radius:10px!important}
.stApp:has(.st-key-expert_console) [data-testid=stExpander] summary:hover{background:var(--console-soft)!important}.stApp:has(.st-key-expert_console) [data-testid=stExpander] summary p{font-size:13px!important;color:var(--console-ink)!important;font-weight:500!important}
.st-key-expert_workarea [data-testid=stHorizontalBlock]:has(.st-key-context_example):has(.st-key-context_normal){flex-wrap:nowrap!important;gap:8px!important;margin:2px 0}.st-key-expert_workarea [data-testid=stHorizontalBlock]:has(.st-key-context_example):has(.st-key-context_normal)>[data-testid=stColumn]:nth-child(1),.st-key-expert_workarea [data-testid=stHorizontalBlock]:has(.st-key-context_example):has(.st-key-context_normal)>[data-testid=stColumn]:nth-child(2){flex:0 0 auto!important;width:auto!important;min-width:0!important}
.stApp:has(.st-key-expert_console) .st-key-context_example button,.stApp:has(.st-key-expert_console) .st-key-context_normal button{background:var(--console-soft)!important;border:0!important;min-height:32px!important;padding:6px 12px!important}.stApp:has(.st-key-expert_console) .st-key-context_example button p,.stApp:has(.st-key-expert_console) .st-key-context_normal button p{font-size:12px!important;font-weight:500!important}.st-key-expert_workarea .st-key-context_scan_button button{min-height:43px!important}
.st-key-expert_evidence .inspector{padding:0;border-left:0;min-height:0}.st-key-expert_evidence .inspector dl{margin:14px 0}.st-key-expert_evidence .inspector-title{font-size:12px;margin:0 0 16px}
.st-key-expert_evidence .inspector p,.st-key-expert_evidence .inspector dt,.st-key-expert_evidence .inspector .evidence-item{color:var(--console-muted)}.st-key-expert_evidence .inspector dd,.st-key-expert_evidence .inspector .evidence-item b{color:var(--console-ink)}.st-key-expert_evidence .inspector dl div,.st-key-expert_evidence .inspector .evidence-item{border-color:var(--console-line)}
.st-key-expert_workarea .scan-table{background:var(--console-panel);border-color:var(--console-line)}.st-key-expert_workarea .scan-table th{background:var(--console-soft);color:var(--console-muted)}.st-key-expert_workarea .scan-table td,.st-key-expert_workarea .scan-table td:first-child{border-color:var(--console-line);color:var(--console-ink)}.st-key-expert_workarea .scan-table .selected,.st-key-expert_workarea .scan-table tr:hover td{background:var(--console-selected)}
.st-key-expert_report_area{min-width:0}.st-key-expert_report_area .report-summary{font-size:15px;line-height:1.8;font-weight:500;padding:17px 19px;border-radius:10px}.st-key-expert_report_area [data-testid=stChatMessage]{border-radius:10px!important}
.st-key-expert_console:has(.st-key-expert_report_area) [data-testid=stHorizontalBlock]:has(>[data-testid=stColumn] .st-key-expert_rail)>[data-testid=stColumn]:nth-child(3){display:none!important}
.st-key-expert_workarea [data-testid=stMarkdownContainer]>div[style*="white-space"][style*="pre-wrap"]{color:var(--console-ink)!important}
.stApp:has(.st-key-expert_paper) .block-container{max-width:1300px;padding-left:38px;padding-right:38px}.stApp:has(.capture-grid) .st-key-expert_controls{padding-bottom:7px;margin-bottom:0}.stApp:has(.capture-grid) .block-container{padding-top:82px!important}
.stApp:has(.capture-grid) .hero{margin:3px 0 8px}.stApp:has(.capture-grid) .hero h1{font-size:26px!important}.stApp:has(.capture-grid) .hero p{font-size:12px;margin-top:4px}.stApp:has(.capture-grid) [data-testid=stVerticalBlock]{gap:.55rem}.stApp:has(.capture-grid) .lifecycle{margin:9px 0 7px}
.stApp:has(.capture-grid) [data-testid=stMetricValue]{font-size:25px}.stApp:has(.capture-grid) .capture-card{min-height:190px;padding:13px 16px 10px;border-radius:10px}.stApp:has(.capture-grid) .section-head{margin-top:10px;margin-bottom:10px}
@media(max-width:1180px){
 .st-key-expert_console [data-testid=stHorizontalBlock]:has(>[data-testid=stColumn] .st-key-expert_rail){flex-wrap:wrap!important}
 .st-key-expert_console [data-testid=stColumn]:has(.st-key-expert_rail){flex:0 0 172px!important;width:172px!important;min-width:172px!important}
 .st-key-expert_console [data-testid=stColumn]:has(.st-key-expert_workarea){flex:1 1 calc(100% - 196px)!important;width:calc(100% - 196px)!important}
 .st-key-expert_console [data-testid=stColumn]:has(.st-key-expert_evidence){position:static;flex:1 1 calc(100% - 196px)!important;width:calc(100% - 196px)!important;margin-left:196px}.st-key-expert_workarea{padding:25px!important}
 .st-key-expert_controls [data-testid=stColumn]:nth-child(2){flex-basis:140px!important}.st-key-expert_controls [data-testid=stColumn]:nth-child(3),.st-key-expert_controls [data-testid=stColumn]:nth-child(4){flex-basis:157px!important}
}
@media(max-width:760px){
 .stApp:has(.st-key-expert_controls) .block-container{padding-left:16px;padding-right:16px}.st-key-expert_controls{padding:0 0 8px;margin-bottom:4px}.st-key-expert_controls [data-testid=stHorizontalBlock]{flex-wrap:wrap!important;gap:4px!important}
 .st-key-expert_controls [data-testid=stColumn]:nth-child(n){min-width:0!important;flex:1 1 28%!important;width:28%!important}.st-key-expert_controls [data-testid=stColumn]:first-child{display:none!important}.st-key-expert_controls button{padding:5px 3px!important}.st-key-expert_controls button p{font-size:10px!important}
 .st-key-expert_console [data-testid=stHorizontalBlock]:has(>[data-testid=stColumn] .st-key-expert_rail){gap:18px!important}
 .st-key-expert_console [data-testid=stColumn]:has(.st-key-expert_rail),.st-key-expert_console [data-testid=stColumn]:has(.st-key-expert_workarea),.st-key-expert_console [data-testid=stColumn]:has(.st-key-expert_evidence){position:static;flex:1 1 100%!important;width:100%!important;min-width:0!important;min-height:0;padding:0;margin:0;border:0}
 .st-key-expert_workarea{padding:23px 19px!important;border-radius:14px}.st-key-expert_evidence{padding:22px!important;border-radius:14px}.console-rail-brand{display:none}.st-key-expert_rail{gap:0!important}
 .stApp:has(.st-key-expert_console) .st-key-expert_rail [data-testid=stRadio] [role=radiogroup]{flex-direction:row;flex-wrap:wrap;gap:4px!important}.stApp:has(.st-key-expert_console) .st-key-expert_rail [data-testid=stRadio] label{width:auto;min-height:38px;gap:6px;padding:8px 9px!important}
 .stApp:has(.st-key-expert_console) .st-key-expert_rail [data-testid=stRadio] label p{font-size:12px!important}.st-key-expert_rail [data-testid=stRadio] label::before{flex-basis:14px;width:14px;height:14px}.st-key-expert_rail>[data-testid=stElementContainer]:has([data-testid=stCaptionContainer]){display:none}
 .stApp:has(.st-key-expert_console) .console-tool-heading h1{font-size:26px!important}.console-tool-heading p{font-size:13px}.st-key-expert_workarea [data-testid=stHorizontalBlock]:has(.st-key-context_example):has(.st-key-context_normal)>[data-testid=stColumn]:nth-child(3){display:none!important}
}
</style>"""


def tool_heading_markup(title,description,eyebrow=""):
    return '<header class="console-tool-heading"><h1>'+escape(str(title))+"</h1><p>"+escape(str(description))+"</p></header>"


def empty_evidence_markup():
    return '<section class="console-evidence-empty"><div class="console-evidence-symbol"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M6 3h9l4 4v14H6V3Z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M14 3v5h5M9 12h7M9 16h4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg></div><strong>분석을 기다리고 있어요</strong><p>검사를 시작하면 탐지된 구간과 판단 근거를 여기에서 확인할 수 있습니다.</p><div class="console-evidence-steps"><span>입력</span><i></i><span>검사</span><i></i><span>근거 확인</span></div></section>'


def rail_brand_markup():
    return '<div class="console-rail-brand"><strong>검사 도구</strong><span>분석 · 기록 · 보고서</span></div>'


def desk_welcome_markup():
    return empty_evidence_markup()
