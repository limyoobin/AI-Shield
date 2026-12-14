"""Local enterprise presentation tokens shared by both application surfaces."""
from __future__ import annotations

LIGHT = dict(canvas="#f5f6f2", panel="#ffffff", soft="#f0f3ed", ink="#20332c", muted="#5f6d64",
             line="#dce4dc", blue="#215b45", selected="#e4eee7", field="#fafbf8",
             good="#246646", good_bg="#edf6f0", warn="#805b12", warn_bg="#fff7e6",
             bad="#a62e36", bad_bg="#fff0f0", disabled="#e7ece6", primary="#174b38", hover="#103d2d")
DARK = dict(canvas="#101b16", panel="#182720", soft="#20332a", ink="#edf4ee", muted="#abbcaf",
            line="#344c3e", blue="#a3d4b9", selected="#294838", field="#14221b",
            good="#9dddb5", good_bg="#233d30", warn="#f0cf87", warn_bg="#423820",
            bad="#ffafb4", bad_bg="#432b32", disabled="#293b30", primary="#256449", hover="#2d7656")
ACCESSIBLE_LIGHT = dict(canvas="#f5f7fa", panel="#ffffff", soft="#edf1f6", ink="#192b3c", muted="#4f6072",
                        line="#b3bfcb", blue="#174e80", selected="#dfedfc", field="#fbfcfe",
                        good="#145581", good_bg="#e6f2ff", warn="#784300", warn_bg="#fff1d4",
                        bad="#66377d", bad_bg="#f5e8fb", disabled="#e4e8ed", primary="#205580", hover="#163e63")
ACCESSIBLE_DARK = dict(canvas="#101820", panel="#19242f", soft="#253242", ink="#f1f5fb", muted="#b6c7d9",
                       line="#687b90", blue="#abd7ff", selected="#233e57", field="#15212d",
                       good="#a8dcff", good_bg="#19394d", warn="#ffdb91", warn_bg="#43351e",
                       bad="#ecc0ff", bad_bg="#3b2b49", disabled="#2c3846", primary="#315c85", hover="#36628c")

SHELL_CSS = r"""<style>
@font-face{font-family:'Pretendard Variable';font-style:normal;font-weight:45 920;font-display:swap;src:url('/app/static/fonts/PretendardVariable.woff2') format('woff2')}
:root{--ui-font:'Pretendard Variable','Segoe UI','Malgun Gothic',sans-serif}
html{scroll-padding-top:94px}
[data-testid=stElementContainer]:has([data-testid=stMarkdownContainer]>style:only-child){display:none!important}
[data-testid=stLayoutWrapper]:has(>.st-key-app_shell_header){display:contents!important}
[data-testid=stMainBlockContainer].block-container{padding-top:112px!important}
.st-key-app_shell_header{position:fixed!important;top:0;left:0;right:0;width:100vw!important;height:76px;z-index:999990;background:var(--ui-panel)!important;color:var(--ui-ink);border-bottom:1px solid var(--ui-line);padding:14px 36px!important;box-sizing:border-box;box-shadow:none;font-family:var(--ui-font)!important}
.st-key-app_shell_header [data-testid=stHorizontalBlock]:has(>[data-testid=stColumn]){display:grid!important;grid-template-columns:minmax(0,1fr) auto max-content;align-items:center;gap:24px!important;height:48px}
.st-key-app_shell_header [data-testid=stColumn]{min-width:0!important;width:auto!important}
.st-key-app_shell_header [data-testid=stColumn]:nth-child(1){flex:1 1 0!important}
.st-key-app_shell_header [data-testid=stColumn]:nth-child(2){flex:0 0 auto!important}
.st-key-appearance_modes,.st-key-appearance_modes [data-testid=stHorizontalBlock]{flex-wrap:nowrap!important;align-items:center;gap:10px!important;width:max-content!important;max-width:100%}
.st-key-app_shell_header [data-testid=stVerticalBlock]{gap:0!important}
.st-key-app_shell_header .document-brand{display:flex;align-items:center;gap:12px;min-height:44px;color:var(--ui-ink)!important;font-size:21px;font-weight:680;letter-spacing:-.55px;white-space:nowrap;font-family:var(--ui-font)!important}
.st-key-app_shell_header .document-brand-icon{display:inline-flex;align-items:center;justify-content:center;width:36px;height:36px;color:#fff;background:#173f35;border-radius:11px;box-shadow:0 3px 9px #173f3510}
.st-key-app_shell_header .document-brand-icon svg{width:22px;height:22px}
.st-key-app_shell_header .document-brand small{font-size:12px;font-weight:450;color:var(--ui-muted)!important;letter-spacing:0;margin-left:10px;padding-left:18px;border-left:1px solid var(--ui-line)}
.st-key-app_shell_header [data-testid=stRadio] [role=radiogroup]{display:flex;flex-wrap:nowrap;gap:3px!important;margin:0!important;background:var(--ui-panel-soft);border-radius:11px;padding:4px}
.st-key-app_shell_header [data-testid=stRadio] label{padding:8px 15px!important;margin:0!important;border:0!important;border-radius:8px!important;color:var(--ui-muted)!important;background:transparent!important;white-space:nowrap;min-height:36px;box-sizing:border-box}
.st-key-app_shell_header [data-testid=stRadio] label>div:first-child{display:none!important}
.st-key-app_shell_header [data-testid=stRadioOption]>div>div:first-child:not([data-testid=stMarkdownContainer]){display:none!important}
.st-key-app_shell_header [data-testid=stRadio] label:has(input:checked){color:var(--ui-blue)!important;background:var(--ui-panel)!important;box-shadow:0 1px 4px #183d2510!important}
.st-key-app_shell_header [data-testid=stRadio] label:has(input:focus-visible){outline:2px solid var(--ui-blue)!important;outline-offset:2px}
.st-key-app_shell_header [data-testid=stRadio] label p{font-family:var(--ui-font)!important;font-size:14px!important;font-weight:600!important;line-height:22px!important;color:inherit!important}
.st-key-app_shell_header [data-testid=stToggle] label,.st-key-app_shell_header [data-testid=stCheckbox] label{min-height:44px;gap:7px;color:var(--ui-muted)!important;margin:0!important;white-space:nowrap;align-items:center!important}
.stApp .st-key-app_shell_header [data-testid=stToggle] label p,.stApp .st-key-app_shell_header [data-testid=stCheckbox] label p{font-family:var(--ui-font)!important;font-size:13px!important;line-height:22px!important;color:var(--ui-muted)!important}
.st-key-app_shell_header label:has(input:focus-visible){outline:2px solid var(--ui-blue);outline-offset:2px}
[data-testid=stHeader]{top:77px!important;z-index:999!important}
[data-testid=stSidebarCollapsedControl]{top:82px!important}
@media(max-width:900px){.st-key-app_shell_header{padding:14px 20px!important}.st-key-app_shell_header .document-brand small{display:none}}
@media(max-width:720px){
  html{scroll-padding-top:122px}
  .st-key-app_shell_header{height:108px;width:100%!important;padding:4px 14px 7px!important}
  .st-key-app_shell_header [data-testid=stHorizontalBlock]:has(>[data-testid=stColumn]){grid-template-columns:minmax(0,1fr) max-content;grid-template-rows:44px 44px;height:auto;gap:4px 8px!important}
  .st-key-app_shell_header [data-testid=stColumn]:nth-child(1){grid-area:1/1}
  .st-key-app_shell_header [data-testid=stColumn]:nth-child(2){grid-area:2/1/3/3;justify-self:start}
  .st-key-app_shell_header [data-testid=stColumn]:nth-child(3){grid-area:1/2;justify-self:end}
  .st-key-app_shell_header .document-brand{gap:7px;font-size:17px}
  .st-key-app_shell_header .document-brand-icon{width:32px;height:32px;border-radius:9px}
  .st-key-app_shell_header [data-testid=stRadio] label{padding:7px 10px!important}
  .st-key-app_shell_header [data-testid=stRadio] label p{font-size:13px!important}
  .stApp [data-testid=stMain] [data-testid=stMainBlockContainer].block-container{padding-top:132px!important}
  [data-testid=stHeader]{top:108px!important}[data-testid=stSidebarCollapsedControl]{top:110px!important}
}
@media(max-width:360px){.st-key-app_shell_header .document-brand>span:not(.document-brand-icon){display:none}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition:none!important}}
</style>"""

DOCUMENT_CSS = r"""<style>
.stApp:has(.doc-hero) .block-container{max-width:1272px;padding:1.4rem 32px 3rem}
.stApp:has(.doc-hero) [data-testid=stVerticalBlock]{gap:16px}
.st-key-doc_page{position:relative;min-width:0}
.document-top-rule{display:none}
.st-key-doc_page>[data-testid=stElementContainer]:has(.doc-progress){position:absolute;top:7px;right:0;width:auto}
.st-key-doc_monitor_workspace{width:100%;max-width:880px;margin-inline:auto;min-width:0;}
.doc-progress{display:flex;align-items:center;gap:10px;margin:0;font-size:12px;color:var(--ui-muted)}
.doc-step{display:flex;align-items:center;gap:7px;white-space:nowrap}.doc-step i{font:600 11px/1.5 var(--ui-font);display:grid;place-items:center;width:24px;height:24px;border:1px solid var(--ui-line);border-radius:50%;font-style:normal;color:var(--ui-muted);background:var(--ui-panel)}
.doc-step.current{color:var(--ui-blue);font-weight:600}.doc-step.current i{background:var(--ui-primary);border-color:var(--ui-primary);color:#fff}.doc-step.complete i{background:var(--ui-selected);border-color:var(--ui-selected);color:var(--ui-blue)}.doc-progress .connector{height:1px;width:22px;background:var(--ui-line)}
.doc-hero{margin:0 0 18px}.doc-hero h1,.doc-hero.compact h1{font-size:32px!important;line-height:1.4!important;letter-spacing:-1.05px!important;color:var(--ui-ink)!important;padding:0!important;margin:0 0 10px!important;font-weight:650!important;word-break:keep-all}.doc-hero p{font-size:15px;line-height:1.75;color:var(--ui-muted);margin:0;word-break:keep-all;max-width:780px}
.st-key-doc_input_layout>[data-testid=stLayoutWrapper]>[data-testid=stHorizontalBlock]{gap:28px!important;align-items:flex-start}
.st-key-doc_input_workspace{background:var(--ui-panel);border:1px solid var(--ui-line);border-radius:18px;padding:28px!important;min-width:0;box-shadow:0 7px 30px #213e2c04}
.st-key-doc_input_aside{min-width:0;padding-top:0}
.doc-aside-panel{padding:27px 25px 24px;background:#173f35;border-radius:18px;color:#fff;word-break:keep-all;overflow-wrap:break-word}
.doc-aside-eyebrow{font-size:11px;font-weight:500;color:#b8d0c0;margin:0 0 19px;letter-spacing:.04em}
.doc-aside-title{font-size:21px;font-weight:600;color:#f6faf6;padding:0;margin:0 0 8px;letter-spacing:-.5px}
.stApp .doc-aside-panel .doc-aside-title{font-size:21px!important;font-weight:600!important;color:#f6faf6!important;letter-spacing:-.5px!important;line-height:1.5!important;padding:0!important;margin:0 0 10px!important}
.stApp .doc-aside-panel .doc-aside-intro{font-size:13px!important;font-weight:400!important;line-height:1.8!important;color:#c2d6c9!important;margin:0!important;padding:0!important}
.stApp .doc-aside-panel .doc-scope-list{list-style:none!important;margin:20px 0 0!important;padding:0!important}
.stApp .doc-aside-panel .doc-scope-list li{margin:0!important;padding:18px 0!important}
.stApp .doc-aside-panel .doc-scope-list li:last-child{padding-bottom:0!important}
.stApp .doc-aside-panel .doc-scope-list b{font-size:14px!important;font-weight:550!important;line-height:1.6!important}
.stApp .doc-aside-note{font-size:12px!important;line-height:1.85!important;color:var(--ui-muted)!important;margin:0!important;padding:4px 5px!important}
.stApp .doc-aside-note strong{display:inline!important;font-size:13px!important;font-weight:550!important;color:var(--ui-ink)!important}
.doc-aside-intro{font-size:13px;line-height:1.75;color:#c2d6c9;margin:0 0 11px}
.doc-scope-list{margin:0;padding:0;list-style:none}.doc-scope-list li{display:flex;gap:13px;padding:18px 0;border-bottom:1px solid #3b6052}.doc-scope-list li:last-child{border-bottom:0;padding-bottom:2px}.doc-scope-list .scope-icon{width:31px;height:31px;display:flex;align-items:center;justify-content:center;flex-shrink:0;border-radius:9px;background:#2c5345;color:#cee3d3}.doc-scope-list .scope-icon svg{width:17px;height:17px}.doc-scope-list b{display:block;font-size:14px;font-weight:550;color:#f2f7f2;margin-bottom:6px}.doc-scope-list .scope-copy{font-size:12px;line-height:1.8;color:#c2d6c9;display:block}
.doc-aside-note{font-size:12px;line-height:1.85;color:var(--ui-muted);margin:0;padding:4px 5px}.doc-aside-note strong{display:block;font-size:13px;font-weight:550;color:var(--ui-ink);margin-bottom:5px}
.st-key-doc_input_workspace [data-testid=stRadio] [role=radiogroup]{gap:4px;background:var(--ui-panel-soft);border-radius:10px;padding:4px;width:max-content;max-width:100%;margin-bottom:3px}
.st-key-doc_input_workspace [data-testid=stRadio] label{border-radius:7px!important;padding:9px 18px!important;margin:0!important;background:transparent!important;color:var(--ui-muted)!important}
.st-key-doc_input_workspace [data-testid=stRadio] label:has(input:checked){color:var(--ui-blue)!important;background:var(--ui-panel)!important;box-shadow:0 1px 3px #173f3510}
.st-key-doc_input_workspace [data-testid=stRadio] label>div:first-child{display:none!important}.st-key-doc_input_workspace [data-testid=stRadioOption]>div>div:first-child:not([data-testid=stMarkdownContainer]){display:none!important}
.st-key-doc_input_workspace [data-testid=stRadio] label p{font-size:14px!important;font-weight:550!important}
.doc-input-footer{display:flex;justify-content:space-between;gap:14px;color:var(--ui-muted);font-size:12px;line-height:1.7;margin:0 0 2px}.doc-input-footer span:last-child{white-space:nowrap;font-variant-numeric:tabular-nums}
.doc-section-label,.doc-examples-label{font-size:13px;font-weight:550;color:var(--ui-ink);margin:5px 0 4px}
.doc-trust-note{display:flex;align-items:center;justify-content:center;gap:7px;color:var(--ui-muted);font-size:12px;line-height:1.6;margin-top:0}.doc-trust-note svg{height:13px;width:13px;flex-shrink:0}
.doc-status-line{display:flex;align-items:center;flex-wrap:wrap;gap:9px;color:var(--ui-muted);font-size:13px;margin:0 0 10px}.doc-status-line i{width:6px;height:6px;border-radius:50%;display:inline-block}.doc-status-line .separator{color:var(--ui-line)}
.doc-paper{border:1px solid var(--ui-line);border-radius:15px;overflow:hidden;background:var(--ui-panel)}.doc-paper-head{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--ui-line);padding:17px 24px;font-size:12px;color:var(--ui-muted);background:var(--ui-panel)}.doc-paper-head strong{font-weight:550;font-size:14px;color:var(--ui-ink)}
.doc-paper-text{padding:26px;max-height:530px;overflow-y:auto;font-size:15px;line-height:2;color:var(--ui-ink);white-space:pre-wrap;overflow-wrap:anywhere;word-break:keep-all;scrollbar-width:thin;scrollbar-color:var(--ui-line) transparent}
.doc-paper-text mark{background:var(--ui-warn-bg);color:var(--ui-warn);padding:2px 1px;border-radius:7px;border-bottom:2px solid #b58b2a}.doc-paper-text mark.selected{background:var(--ui-selected);color:var(--ui-blue);border-color:var(--ui-blue)}.doc-paper-text mark.removed{text-decoration:line-through;background:var(--ui-disabled);color:var(--ui-muted);border-color:var(--ui-line)}.doc-paper-text mark.kept{background:var(--ui-good-bg);border-color:var(--ui-good);color:var(--ui-good)}
.doc-finding-label{display:inline-flex;padding:5px 9px;background:var(--ui-warn-bg);color:var(--ui-warn);font-size:11px;font-weight:550;border-radius:6px;margin:5px 0 11px}.doc-finding-label.security{background:var(--ui-bad-bg);color:var(--ui-bad)}.doc-finding-label.ai{background:var(--ui-selected);color:var(--ui-blue)}
.doc-finding-heading{font-size:20px;font-weight:600;color:var(--ui-ink);margin:0 0 10px;line-height:1.5;word-break:keep-all}.doc-finding-description{font-size:14px;color:var(--ui-muted);line-height:1.8;margin:12px 0}.doc-location{color:var(--ui-muted);font-size:12px;margin:0 0 10px}.doc-selection-note{color:var(--ui-blue);font-size:13px;line-height:1.6;margin:4px 0 10px}
.doc-empty-result{padding:32px;background:var(--ui-panel);border:1px solid var(--ui-line);border-radius:16px}.doc-empty-result b{font-size:18px;color:var(--ui-ink)}.doc-empty-result p{font-size:14px;color:var(--ui-muted);margin:8px 0 0}.doc-review-count{font-size:12px;color:var(--ui-muted);padding-top:8px;line-height:1.6}.doc-finish-icon{display:none}
.doc-result-summary{background:var(--ui-panel);border:1px solid var(--ui-line);border-radius:15px;padding:10px 24px;margin:5px 0 14px}.doc-summary-row{display:flex;justify-content:space-between;gap:15px;font-size:14px;line-height:1.7;padding:15px 0;color:var(--ui-muted);border-bottom:1px solid var(--ui-line)}.doc-summary-row:last-child{border-bottom:0}.doc-summary-row strong{font-weight:550;color:var(--ui-ink)}
.doc-footer{border-top:1px solid var(--ui-line);margin-top:30px;padding-top:18px;display:flex;justify-content:space-between;gap:20px;font-size:11px;color:var(--ui-muted);line-height:1.7}
@media(max-width:1000px){.st-key-doc_input_layout>[data-testid=stLayoutWrapper]>[data-testid=stHorizontalBlock]{gap:20px!important}.st-key-doc_input_workspace{padding:22px!important}.doc-aside-panel{padding:23px 20px}.st-key-doc_page>[data-testid=stElementContainer]:has(.doc-progress){position:static;width:auto;margin-bottom:6px}.doc-hero{margin-top:2px}}
@media(max-width:760px){.stApp:has(.doc-hero) .block-container{padding-left:18px;padding-right:18px}.st-key-doc_input_layout>[data-testid=stLayoutWrapper]>[data-testid=stHorizontalBlock]{flex-wrap:wrap!important}.st-key-doc_input_layout>[data-testid=stLayoutWrapper]>[data-testid=stHorizontalBlock]>[data-testid=stColumn]{width:100%!important;flex:1 1 100%!important;min-width:0!important}.st-key-doc_input_aside{padding-top:4px}.doc-hero h1,.doc-hero.compact h1{font-size:28px!important}.doc-hero p{font-size:14px}.doc-paper-text{padding:20px;max-height:440px}.doc-progress{gap:8px;font-size:11px}.doc-progress .connector{width:16px}.doc-input-footer{font-size:11px}.doc-footer{flex-direction:column;gap:4px}.st-key-doc_input_workspace{padding:19px!important}}
</style>"""

REPORT_CSS = r"""<style>
[class*="st-key-"][class*="_report_workspace"]{padding:6px 0;min-width:0;container-type:inline-size;container-name:inspection-report}
.report-eyebrow{font-size:12px;color:var(--ui-muted);margin:0 0 5px}
.report-summary{font-size:15px;line-height:1.8;color:var(--ui-ink);font-weight:500;margin:0 0 16px;padding:14px 16px;background:var(--ui-panel-soft);border:1px solid var(--ui-line);border-radius:12px;overflow-wrap:anywhere;word-break:keep-all}
.report-evidence-count{font-size:12px;color:var(--ui-muted);margin-bottom:10px}
[class*="st-key-"][class*="_report_workspace"] [data-testid=stHorizontalBlock]{gap:28px}
[class*="st-key-"][class*="_report_workspace"] [data-testid=stChatMessage]{background:var(--ui-panel-soft);border:0;border-radius:10px;padding:14px;margin:4px 0 12px;min-width:0}
[class*="st-key-"][class*="_report_workspace"] [data-testid=stChatMessageContent]{min-width:0;overflow-wrap:anywhere}
[class*="st-key-"][class*="_report_workspace"] [data-testid=stText],[class*="st-key-"][class*="_report_workspace"] [data-testid=stText] pre,[class*="st-key-"][class*="_report_workspace"] [data-testid=stText]>span{font-family:inherit!important;font-size:13px!important;line-height:1.85!important;white-space:pre-wrap;overflow-wrap:anywhere;color:var(--ui-ink)!important}
[class*="st-key-"][class*="_report_workspace"] [data-testid=stChatMessageAvatarAssistant],[class*="st-key-"][class*="_report_workspace"] [data-testid=stChatMessageAvatarUser]{background:var(--ui-selected)!important;color:var(--ui-blue)!important;border-radius:7px}
@container inspection-report (max-width:720px){[class*="st-key-"][class*="_report_workspace"] [data-testid=stHorizontalBlock]{flex-wrap:wrap!important}[class*="st-key-"][class*="_report_workspace"] [data-testid=stColumn]{flex:1 1 100%!important;width:100%!important;min-width:0!important}}
</style>"""

BASE_CSS = r"""
.stApp,[data-testid=stAppViewContainer],[data-testid=stMain]{background:var(--ui-canvas)!important;color:var(--ui-ink)!important;font-family:var(--ui-font)!important;-webkit-font-smoothing:antialiased}
[data-testid=stSidebar]{display:none!important}[data-testid=stHeader]{background:transparent!important;pointer-events:none}[data-testid=stHeader] button{pointer-events:auto}[data-testid=stToolbar]{visibility:hidden}footer{display:none}
.stApp h1,.stApp h2,.stApp h3,.stApp h4{font-family:var(--ui-font)!important;color:var(--ui-ink)!important;letter-spacing:-.4px}
.stApp h2{font-size:21px!important;font-weight:600!important}.stApp h3{font-size:17px!important;font-weight:600!important}.stApp h4{font-size:14px!important;font-weight:600!important}
.stApp [data-testid=stMarkdownContainer]>p,.stApp [data-testid=stMarkdownContainer]>ul,.stApp [data-testid=stMarkdownContainer]>ol{font-family:var(--ui-font)!important;font-size:14px;line-height:1.8;color:var(--ui-ink);word-break:keep-all;overflow-wrap:anywhere}
.stApp [data-testid=stWidgetLabel] p{font-family:var(--ui-font)!important;font-size:14px!important;font-weight:500;color:var(--ui-ink)!important}
.stApp .stButton button,.stApp .stDownloadButton button,.stApp .stFormSubmitButton button,.stApp [data-testid=stPopover] button{min-height:42px!important;border-radius:10px!important;background:var(--ui-panel)!important;color:var(--ui-ink)!important;border:1px solid var(--ui-line)!important;box-shadow:none!important;font-weight:500}
.stApp .stButton button p,.stApp .stDownloadButton button p,.stApp .stFormSubmitButton button p,.stApp [data-testid=stPopover] button p{font-size:13px!important;font-weight:550!important;line-height:1.6!important;color:inherit!important}
.stApp .stButton button:hover,.stApp .stDownloadButton button:hover,.stApp [data-testid=stPopover] button:hover{background:var(--ui-panel-soft)!important;border-color:var(--ui-blue)!important;color:var(--ui-blue)!important}
.stApp .stButton button[kind=primary],.stApp .stDownloadButton button[kind=primary],.stApp .stFormSubmitButton button[kind=primary]{background:var(--ui-primary)!important;color:white!important;border-color:var(--ui-primary)!important;min-height:44px!important}
.stApp .stButton button[kind=primary]:hover,.stApp .stDownloadButton button[kind=primary]:hover{background:var(--ui-hover)!important;border-color:var(--ui-hover)!important;color:#fff!important}
.stApp .stButton button:disabled,.stApp .stDownloadButton button:disabled{background:var(--ui-disabled)!important;color:var(--ui-muted)!important;border-color:var(--ui-line)!important;opacity:.65}
.stApp button:focus-visible,.stApp a:focus-visible{outline:2px solid var(--ui-blue)!important;outline-offset:3px}
.stApp .stTextArea [data-baseweb=textarea],.stApp .stTextInput [data-baseweb=input],.stApp .stNumberInput [data-baseweb=input],.stApp .stSelectbox [data-baseweb=select]>div,.stApp .stMultiSelect [data-baseweb=select]>div,.stApp [data-testid=stTextAreaRootElement],.stApp [data-testid=stTextInputRootElement],.stApp [data-testid=stNumberInputContainer],.stApp .stSelectbox .react-aria-ComboBox>[role=group],.stApp .stMultiSelect [role=group]{background:var(--ui-field)!important;color:var(--ui-ink)!important;border:1px solid var(--ui-line)!important;border-radius:10px!important;box-shadow:none!important}
.stApp [data-testid=stTextAreaRootElement]{overflow:hidden}
.stApp .stTextArea textarea,.stApp .stTextInput input,.stApp .stNumberInput input{font-family:var(--ui-font)!important;font-size:15px!important;line-height:1.85!important;background:var(--ui-field)!important;color:var(--ui-ink)!important;caret-color:var(--ui-blue);padding:16px!important}
.stApp textarea::placeholder,.stApp input::placeholder{color:var(--ui-muted)!important}
.stApp .stSelectbox input[role=combobox],.stApp .stMultiSelect input[role=combobox],.stApp .stSelectbox [role=group]>button,.stApp .stMultiSelect [role=group]>button{background:transparent!important;color:var(--ui-ink)!important;font-size:13px!important}
.react-aria-Popover,[data-rac][role=listbox],[data-baseweb=popover],[data-baseweb=menu]{background:var(--ui-panel)!important;color:var(--ui-ink)!important;border-color:var(--ui-line)!important}
[data-rac][role=option],[data-baseweb=popover] li{background:var(--ui-panel)!important;color:var(--ui-ink)!important;font-size:13px!important}[data-rac][role=option][data-focused],[data-rac][role=option][data-selected],[data-baseweb=popover] li:hover{background:var(--ui-selected)!important;color:var(--ui-blue)!important}
.stApp [data-testid=stFileUploader] section{min-height:150px!important;padding:22px!important;background:var(--ui-panel-soft)!important;border:1px dashed var(--ui-line)!important;border-radius:10px!important;color:var(--ui-ink)}
.stApp [data-testid=stFileUploader] section svg{color:var(--ui-muted)!important}.stApp [data-testid=stFileUploader] small{font-size:12px;color:var(--ui-muted)}
.stApp [data-testid=stExpander]{border:1px solid var(--ui-line)!important;border-radius:10px!important;background:var(--ui-panel)!important;box-shadow:none!important}
.stApp [data-testid=stExpander] details,.stApp [data-testid=stExpander] summary{background:var(--ui-panel)!important;color:var(--ui-ink)!important;border:0!important;border-radius:10px!important}.stApp [data-testid=stExpander] summary p{font-size:13px!important;font-weight:500!important;color:var(--ui-ink)!important}.stApp [data-testid=stExpander] summary:hover{background:var(--ui-panel-soft)!important}
.stApp [data-testid=stCaptionContainer]{opacity:1!important}.stApp [data-testid=stCaptionContainer] p{color:var(--ui-muted)!important;font-size:12px!important;line-height:1.8!important}
.stApp [data-testid=stAlert]{padding:0!important;border:0!important;background:transparent!important;border-radius:10px!important}
.stApp [data-testid=stAlertContainer]{padding:12px 14px!important;background:var(--ui-selected)!important;color:var(--ui-ink)!important;border:1px solid var(--ui-line);border-radius:10px!important}
.stApp [data-testid=stAlertContainer] p,.stApp [data-testid=stAlertContainer] li{font-size:13px!important;line-height:1.8!important;color:inherit!important}
.stApp [data-testid=stAlertContainer]:has([data-testid=stAlertContentWarning]){background:var(--ui-warn-bg)!important;color:var(--ui-warn)!important}.stApp [data-testid=stAlertContainer]:has([data-testid=stAlertContentError]){background:var(--ui-bad-bg)!important;color:var(--ui-bad)!important}.stApp [data-testid=stAlertContainer]:has([data-testid=stAlertContentSuccess]){background:var(--ui-good-bg)!important;color:var(--ui-good)!important}
.stApp [data-testid=stCode]{border:1px solid var(--ui-line)!important;border-radius:10px!important;background:var(--ui-panel-soft)!important}.stApp [data-testid=stCode] code{font-size:13px!important;line-height:1.85!important;color:var(--ui-ink)!important;font-family:Consolas,'Malgun Gothic',monospace!important}
.stApp p code,.stApp li code{background:var(--ui-selected);color:var(--ui-blue)}.stApp a{color:var(--ui-blue)}
.stApp [role=tablist]{background:transparent!important;border-bottom:1px solid var(--ui-line)!important;gap:20px!important;padding:0!important;overflow-x:auto}
.stApp [role=tab]{border-radius:0!important;background:transparent!important;color:var(--ui-muted)!important;padding:10px 0!important;font-size:13px!important;white-space:nowrap}.stApp [role=tab][aria-selected=true]{color:var(--ui-blue)!important;box-shadow:inset 0 -2px var(--ui-blue)}.stApp [data-baseweb=tab-highlight]{background:var(--ui-blue)!important}
.stApp [data-testid=stCheckbox] label,.stApp [data-testid=stToggle] label,.stApp [data-testid=stRadio] label{color:var(--ui-ink)}
.stApp [data-testid=stMetricValue]{color:var(--ui-ink)!important}.stApp [data-testid=stMetricLabel] p{color:var(--ui-muted)!important}
.stApp [data-testid=stText],.stApp [data-testid=stText]>span{color:var(--ui-ink);font-family:var(--ui-font);font-size:14px;line-height:1.85;white-space:pre-wrap;overflow-wrap:anywhere}
.capture-card,.trace-record,.empty-worklist{background:var(--ui-panel);border-color:var(--ui-line)}.safe-preview,.empty-sample,.info-strip{background:var(--ui-panel-soft);border-color:var(--ui-line);color:var(--ui-ink)}
.card-meta,.card-foot,.life-top,.life-num,.life-step.waiting .life-state,.section-head p,.session-tag,.card-number,.hexview th,.hexview td,.action-row,.audit-row,.overview-footer,.inspector p,.inspector dt{color:var(--ui-muted)}
.card-meta b,.life-state,.action-name,.action-state,.audit-row code,.audit-row span,.audit-row strong,.trace-record .line,.inspector dd{color:var(--ui-ink)}
.status.safe{color:var(--ui-good);background:var(--ui-good-bg)}.status.clean{color:var(--ui-warn);background:var(--ui-warn-bg)}.status.block{color:var(--ui-bad);background:var(--ui-bad-bg)}.status.wait{color:var(--ui-muted);background:var(--ui-panel-soft)}
.hexview .bad{background:var(--ui-bad-bg);color:var(--ui-bad)}.hexview .good{color:var(--ui-muted)}
"""

COLORBLIND_CSS = """
.doc-paper-text mark{border-bottom:2px dashed var(--ui-warn)}
.doc-paper-text mark.selected{border:2px solid var(--ui-blue);font-weight:600}
.doc-paper-text mark.kept{border:0;border-bottom:3px double var(--ui-good)}
.doc-paper-text mark.removed{border:0;text-decoration:line-through 2px}
.doc-finding-label,.status{align-items:center;gap:.35em}
.doc-finding-label::before,.status.clean::before{content:"△ "}.doc-finding-label.security::before,.status.block::before{content:"◆ "}
.doc-finding-label.ai::before{content:"◇ "}.status.safe::before{content:"✓ "}.status.wait::before{content:"… "}
.doc-status-line i{display:none}
.stApp [data-testid=stAlertContainer]:has([data-testid=stAlertContentWarning]){border-inline-start:4px dashed var(--ui-warn)}
.stApp [data-testid=stAlertContainer]:has([data-testid=stAlertContentError]){border-inline-start:6px double var(--ui-bad)}
.stApp [data-testid=stAlertContainer]:has([data-testid=stAlertContentSuccess]){border-inline-start:4px solid var(--ui-good)}
.trace-record,.result-banner.block{border-inline-start:6px double var(--ui-bad)}
.trace-record.safe,.result-banner.safe{border-inline-start:4px solid var(--ui-good)}
.result-banner.clean{border-inline-start:4px dashed var(--ui-warn)}
.stApp .result-banner{background:var(--ui-panel);color:var(--ui-ink)}
.stApp .result-banner :is(strong,p,b,span,small){color:var(--ui-ink)}
.hexview .bad{font-weight:700;text-decoration:underline double}
.stApp [data-testid=stMarkdownContainer] a{text-decoration:underline}
.st-key-app_shell_header [data-testid=stRadio] label:has(input:checked){box-shadow:inset 0 -2px var(--ui-blue)!important}
"""


def theme_css(theme, *, colorblind=False):
    dark = theme == "dark"
    values = DARK if dark else LIGHT
    if colorblind:
        values = ACCESSIBLE_DARK if dark else ACCESSIBLE_LIGHT
    aliases = {"soft":"panel-soft", "good_bg":"good-bg", "warn_bg":"warn-bg", "bad_bg":"bad-bg"}
    tokens = ";".join(f"--ui-{aliases.get(k,k)}:{v}" for k,v in values.items())
    legacy = ";--ink:var(--ui-ink);--muted:var(--ui-muted);--line:var(--ui-line);--canvas:var(--ui-canvas);--accent:var(--ui-blue);--teal:var(--ui-blue)"
    dark_table = ".stApp [data-testid=stDataFrame] canvas{filter:invert(.88) hue-rotate(180deg)}" if dark else ""
    semantic_styles = COLORBLIND_CSS if colorblind else ""
    return "<style>:root{color-scheme:"+("dark" if dark else "light")+";"+tokens+legacy+"}"+BASE_CSS+dark_table+semantic_styles+"</style>"
