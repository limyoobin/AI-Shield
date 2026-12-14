"""File inspection result shown directly in the document workflow."""
import streamlit as st

from ai_shield.files.file_report import build_file_report


def report_context(result, body_review):
    review = body_review or {}
    original = result.get("details", {}).get("original_body_context", {})
    return {"review_findings": review.get("findings", []) + original.get("findings", []),
            "context_coverage": review.get("context_result", original).get("coverage"),
            "ai_state": review.get("ai_result", {}).get("state")}


def render_file_report(result, *, current=True, policy=None, body_review=None, body_available=False):
    report=build_file_report(result)
    chat_action = st.empty()
    caption_color='#b3becd' if st.session_state.get('ui_theme')=='dark' else '#576675'
    st.markdown('<style>.st-key-doc_file_report [data-testid="stCaptionContainer"]{opacity:1!important}.st-key-doc_file_report [data-testid="stCaptionContainer"] p{color:'+caption_color+'!important;line-height:1.65!important}</style>',unsafe_allow_html=True)
    with st.expander("파일 보안 검사 상세", expanded=not body_available, key='doc_file_report'):
        st.markdown('#### 파일 보안 검사 결과')
        tone='error' if report['verdict'] in {'BLOCK','ERROR'} else 'info' if report['original_file_approved'] else 'warning'
        getattr(st,tone)(report['headline'])
        st.caption(report['format_label']+' · '+f"{result.get('input_length',0):,} bytes")
        for check in report['checks']:
            label,body=st.columns([1,2.8])
            label.markdown('**'+check['label']+'**')
            body.markdown('**'+check['state']+'**')
            body.caption(check['meaning'])
        if report['signature_hex']:
            st.caption('형식 시그니처 · '+report['signature_hex'])
        st.caption(report['coverage_note'])
        if result.get('findings'):
            with st.expander('탐지 근거 보기',expanded=report['verdict'] in {'BLOCK','REVIEW','ERROR'}):
                for finding in result['findings'][:32]:
                    st.write(finding['explanation'])
                    location = finding.get('location', {})
                    if finding.get('rule_id') == 'VISUAL_TEXT_UNREADABLE' and type(location.get('page')) is int:
                        st.caption(f"판독할 수 없는 화면 · PDF {location['page']}쪽")
                    elif location.get('kind') == 'image_pixels' and location.get('bbox'):
                        xs, ys = zip(*location['bbox'])
                        source = f"PDF {location['page']}쪽을 그린 이미지" if 'page' in location else '이미지'
                        first, last = location.get('line_start'), location.get('line_end')
                        lines = (f'OCR {first}행 · ' if first == last else f'OCR {first}–{last}행 · ') if first and last else ''
                        st.caption(f'{lines}{source} 왼쪽 위 기준 · 가로 {min(xs):.0f}–{max(xs):.0f} px · 세로 {min(ys):.0f}–{max(ys):.0f} px')
                    elif location.get('kind') == 'qr_code' and 'page' in location:
                        st.caption(f"QR 위치 · PDF {location['page']}쪽")
                    elif location.get('kind') == 'pdf_annotation_text':
                        st.caption(f"PDF {location['page']}쪽 · {location['annotation']}번째 주석")
                    st.caption(finding['rule_id'])
                if len(result['findings'])>32: st.caption('화면에는 처음 32개 근거를 표시해요.')
        with st.expander('검사 범위와 파일 식별값'):
            st.write('SHA-256')
            st.code(result.get('input_sha256',''),language=None)
            st.write('파일의 내용을 식별하는 값이며 평판 조회 결과가 아니에요.')
            for limitation in result.get('limitations',[]): st.caption(limitation)
        if report['can_download'] and not body_available:
            label='정제 파일 다운로드' if report['verdict']=='SANITIZE' else '검사한 파일 다운로드'
            st.download_button(label,result['clean_bytes'],file_name=result.get('clean_filename','ai-shield-reviewed.txt'),
                               mime=result.get('clean_mime_type','application/octet-stream'),disabled=not current,
                               key='doc_file_download',width='stretch')
            st.caption('다운로드는 표시된 검사 범위에 한해 제공해요. 보안상 안전함을 보증하지 않아요.')
    with st.expander('이 문서의 검사 결과에 질문하기'):
        from ai_shield.ui.report_workspace import render_report_workspace
        report_for_chat = render_report_workspace(result, policy, key="doc_file", current=current,
                                **report_context(result, body_review), preferred_model=(body_review or {}).get("upload_model"))
    from ai_shield.chat.conversation_report import render_open_report
    with chat_action.container():
        render_open_report("doc_file", report_for_chat, policy, current)
