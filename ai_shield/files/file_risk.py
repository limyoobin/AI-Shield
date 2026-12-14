"""Bounded, in-memory static file-risk indicators; never an antivirus verdict.

This preflight supplements (and never replaces) the PNG/JPEG/PDF/Hangul parsers.
No file is opened by its native application, executed, saved, uploaded or fetched.
References: OWASP File Upload Cheat Sheet; EICAR test-file definition.
"""
from __future__ import annotations

import hashlib
import html
import re
import unicodedata
from html.parser import HTMLParser

from ai_shield.shared import MAX_FILE_BYTES, MAX_HTML_CHARS, make_finding

RISK_ENGINE_VERSION = 'offline-file-risk-1'
MAX_MARKUP_TAGS = 4096
MAX_FINDINGS = 64
MAX_COMMAND_LINE = 8192
MAX_SIGNATURE_BYTES = 4096
ACTIVE_EXTENSIONS = {
    '.exe','.dll','.com','.scr','.cpl','.msi','.msp','.sys','.drv','.ocx',
    '.ps1','.psm1','.psd1','.bat','.cmd','.vbs','.vbe','.js','.jse','.wsf','.wsh',
    '.hta','.lnk','.url','.scf','.reg','.sh','.bash','.zsh','.py','.pyw','.jar',
    '.app','.dmg','.apk','.deb','.rpm','.desktop','.command','.pyc','.pyo','.msc',
    '.php','.php3','.php4','.php5','.phtml','.pht','.jsp','.jspx','.asp','.aspx','.cgi','.pl','.rb','.lua',
}
SIGNATURE_EXTENSIONS = {
    'png':{'.png'}, 'jpeg':{'.jpg','.jpeg'}, 'pdf':{'.pdf'}, 'cfb':{'.hwp'},
    'zip':{'.hwpx','.zip','.docx','.docm'}, 'gif':{'.gif'}, 'webp':{'.webp'}, 'bmp':{'.bmp'},
    'tiff':{'.tif','.tiff'},
}
TEXT_EXTENSIONS = {'.txt','.html','.htm','.svg'}
KNOWN_EXTENSIONS = ACTIVE_EXTENSIONS | TEXT_EXTENSIONS | set().union(*SIGNATURE_EXTENSIONS.values())
EXECUTABLE_KINDS = {'dos_mz','pe','elf','mach_o','fat_binary_or_java','windows_shortcut'}
_LIMITATIONS = [
    '정적 위험 징후 단계는 백신 엔진·악성코드 데이터베이스·실행 샌드박스 검사를 수행하지 않습니다. 선택한 로컬 백신 결과는 별도로 표시합니다.',
    '시그니처 일치는 파일 형식 단서입니다. 악성코드 부재나 전자서명의 신뢰성을 보장하지 않습니다.',
    '압축 내부·난독화·취약점 악용·이미지 픽셀의 모든 공격을 탐지하지 않습니다. 지원 컨테이너는 별도 구조 검사를 거칩니다.',
]
_MESSAGES = {
    'INPUT_LIMIT':'입력 형식이나 크기가 검사 한도를 벗어나 파일 전달을 보류합니다.',
    'AMBIGUOUS_FILENAME':'파일명에 제어 문자·방향 제어·모호한 경로 표기가 있어 형식 판단을 보류합니다.',
    'EXECUTABLE_HEADER':'실행파일 또는 바로가기 형식의 헤더를 발견했습니다. 악성 여부를 확정한 것은 아니며 문서 전달 대상으로 허용하지 않습니다.',
    'ACTIVE_EXTENSION':'실행파일·스크립트·설정 변경·바로가기 확장자입니다. 문서 검사 경로에서는 실행하거나 전달하지 않습니다.',
    'SIGNATURE_MISMATCH':'파일 확장자와 실제 바이트 시그니처가 맞지 않습니다. 형식을 바꿔 표시한 파일의 전달을 차단합니다.',
    'UNSUPPORTED_CONTAINER':'공유 컨테이너 형식의 헤더만 확인했습니다. 이 확장자의 내부 문서 형식은 지원하지 않아 검토가 필요합니다.',
    'SCRIPT_HEADER':'스크립트 실행을 지정하는 시작 구문을 발견했습니다. 악성 확정이 아닌 실행 가능한 콘텐츠로 분류합니다.',
    'ACTIVE_MARKUP':'HTML/SVG 안에 스크립트·삽입 개체·프레임 등 실행 가능한 요소가 있습니다. 원본 전달을 보류합니다.',
    'EVENT_HANDLER':'HTML/SVG 이벤트 처리 코드가 있습니다. 파일을 열 때 실행될 수 있어 원본 전달을 보류합니다.',
    'ACTIVE_URI':'스크립트 또는 활성 문서를 가리키는 URI가 있습니다. 링크를 열거나 코드를 실행하지 않고 보류합니다.',
    'EXTERNAL_FORM':'외부 대상으로 데이터를 보내는 폼 동작이 있습니다. 전송 권한·수신처를 확인하지 못해 보류합니다.',
    'AUTO_REDIRECT':'페이지를 자동으로 다른 위치로 보내는 새로고침 지시가 있습니다. 목적지에 접속하지 않고 보류합니다.',
    'EXTERNAL_XML':'외부 XML 개체나 문서 형식 선언을 발견했습니다. 외부 파일·주소는 읽지 않으며 전달을 보류합니다.',
    'MARKUP_LIMIT':'마크업의 크기·요소 수가 검사 한도를 넘거나 파싱을 완료하지 못해 전달을 보류합니다.',
    'TEXT_LIMIT':'텍스트 정적 검사의 크기 한도를 넘어 전체 검사를 완료하지 못했습니다.',
    'ENCODED_COMMAND':'명령행 형태의 인코딩된 PowerShell 실행 요청을 발견했습니다. 코드를 실행하지 않고 검토를 요청합니다.',
    'DOWNLOAD_EXECUTE':'외부 다운로드와 실행을 연결하는 명령행을 발견했습니다. 기술 설명과 구분한 제한된 패턴 검사이며 실제 코드는 실행하지 않습니다.',
    'TEST_SIGNATURE':'EICAR 백신 시험용 표식을 확인했습니다. 실제 악성코드가 아닌 표준 시험 데이터이며 전달을 차단합니다.',
}


def signature_kind(data: bytes) -> str:
    if data.startswith(b'\x89PNG\r\n\x1a\n'): return 'png'
    if data.startswith(b'\xff\xd8'): return 'jpeg'
    if data.startswith(b'%PDF-'): return 'pdf'
    if data.startswith(bytes.fromhex('d0cf11e0a1b11ae1')): return 'cfb'
    if data.startswith((b'PK\x03\x04',b'PK\x05\x06',b'PK\x07\x08')): return 'zip'
    if data.startswith((b'GIF87a',b'GIF89a')): return 'gif'
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP': return 'webp'
    if data.startswith(b'BM'): return 'bmp'
    if data.startswith((b'II*\x00',b'MM\x00*')): return 'tiff'
    if data.startswith(b'MZ'):
        offset = int.from_bytes(data[60:64], 'little') if len(data) >= 64 else 0
        return 'pe' if 64 <= offset <= len(data)-4 and data[offset:offset+4] == b'PE\x00\x00' else 'dos_mz'
    if data.startswith(b'\x7fELF'): return 'elf'
    if data[:4] in {bytes.fromhex(value) for value in ('feedface','cefaedfe','feedfacf','cffaedfe')}: return 'mach_o'
    if data[:4] in {bytes.fromhex(value) for value in ('cafebabe','bebafeca','cafebabf','bfbafeca')}: return 'fat_binary_or_java'
    if data.startswith(bytes.fromhex('4c0000000114020000000000c000000000000046')): return 'windows_shortcut'
    return 'unknown'


def _decode(data):
    try:
        if data.startswith((b'\xff\xfe',b'\xfe\xff')):
            text = data.decode('utf-16')
        else:
            text = data.decode('utf-8-sig')
    except UnicodeError:
        return None
    if '\x00' in text or any(ord(c) < 32 and c not in '\t\r\n\f' for c in text):
        return None
    return text


def _uri(value):
    value = unicodedata.normalize('NFKC', html.unescape(value))
    return ''.join(c for c in value if not c.isspace() and ord(c) >= 32).lower()


class _MarkupRisk(HTMLParser):
    """Non-rendering tokenizer: entity/attribute values are never fetched/evaluated."""
    ACTIVE = {'script','iframe','frame','object','embed','applet','foreignobject','base'}
    def __init__(self, text, add):
        super().__init__(convert_charrefs=True)
        self.text, self.add, self.count = text, add, 0
        self.lines = [0] + [m.end() for m in re.finditer('\n',text)]
    def location(self):
        line,column=self.getpos()
        start=self.lines[line-1]+column
        return {'kind':'decoded_text','start':start,'end':min(len(self.text),start+len(self.get_starttag_text() or '<'))}
    def handle_starttag(self, tag, attrs):
        self.count += 1
        if self.count > MAX_MARKUP_TAGS: raise ValueError('MARKUP_LIMIT')
        tag=tag.lower().split(':')[-1]
        attrs={str(k).lower():v or '' for k,v in attrs}
        location=self.location()
        inert_json=tag=='script' and attrs.get('type','').strip().lower() in {'application/json','application/ld+json'} and not attrs.get('src')
        if tag in self.ACTIVE and not inert_json: self.add('ACTIVE_MARKUP','REVIEW',location)
        if any(re.fullmatch(r'on[a-z]+',key) and value.strip() for key,value in attrs.items()): self.add('EVENT_HANDLER','REVIEW',location)
        for key in ('href','src','action','formaction','xlink:href'):
            value=_uri(attrs.get(key,''))
            if value.startswith(('javascript:','vbscript:','data:text/html','data:application/xhtml+xml','data:image/svg+xml')):
                self.add('ACTIVE_URI','REVIEW',location)
            if key in {'action','formaction'} and value.startswith(('http://','https://','//')):
                self.add('EXTERNAL_FORM','REVIEW',location)
        if tag=='meta' and attrs.get('http-equiv','').strip().lower()=='refresh':
            self.add('AUTO_REDIRECT','REVIEW',location)
        if 'srcdoc' in attrs: self.add('ACTIVE_MARKUP','REVIEW',location)
    def handle_startendtag(self, tag, attrs): self.handle_starttag(tag,attrs)
    def handle_decl(self, decl):
        if re.search(r'\b(?:SYSTEM|PUBLIC|ENTITY)\b',decl,re.I): self.add('EXTERNAL_XML','REVIEW')
    def unknown_decl(self, data): self.add('EXTERNAL_XML','REVIEW')


def inspect_file_risk(filename: str, data: bytes, *, header_only: bool = False) -> dict:
    result={'status':'CLEAR','findings':[],'reason_codes':[], 'limitations':list(_LIMITATIONS),
            'details':{'engine':RISK_ENGINE_VERSION,'format_hint':'unknown','extension':'UNKNOWN',
                'signature_checked':False,'signature_match':None,'active_content_checked':False,
                'text_commands_checked':False,'antivirus_status':'NOT_RUN','digital_signature_status':'NOT_VERIFIED'}}
    seen=set()
    def add(code,status='REVIEW',location=None):
        if code in seen: return
        seen.add(code)
        if status=='BLOCK' or result['status']=='CLEAR': result['status']=status
        finding=make_finding('FILE_RISK_'+code,'file_risk','HIGH' if status=='BLOCK' else 'MEDIUM',
                             location or {'kind':'file'},_MESSAGES[code])
        finding.update(decision=status,detector=RISK_ENGINE_VERSION)
        if len(result['findings']) < MAX_FINDINGS: result['findings'].append(finding)
        result['reason_codes'].append(finding['rule_id'])
    if not isinstance(filename,str) or not isinstance(data,bytes) or not data or len(data)>MAX_FILE_BYTES or len(filename)>255:
        add('INPUT_LIMIT');return result
    if header_only:
        result['details']['scope'] = 'header_only'
        data = data[:MAX_SIGNATURE_BYTES]
    basename=filename.replace('\\','/').rsplit('/',1)[-1].rstrip(' .')
    extension='.'+basename.rsplit('.',1)[-1].lower() if '.' in basename else ''
    result['details']['extension']=extension if extension in KNOWN_EXTENSIONS else 'UNKNOWN'
    if any(ord(c)<32 or c in '\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069' for c in filename) or ':' in basename:
        add('AMBIGUOUS_FILENAME')
    kind=signature_kind(data)
    result['details'].update(format_hint=kind,signature_checked=kind!='unknown')
    if kind in EXECUTABLE_KINDS: add('EXECUTABLE_HEADER','BLOCK',{'kind':'bytes','start':0,'end':min(len(data),64)})
    if extension in ACTIVE_EXTENSIONS: add('ACTIVE_EXTENSION','BLOCK')
    if kind in SIGNATURE_EXTENSIONS:
        match=extension in SIGNATURE_EXTENSIONS[kind]
        result['details']['signature_match']=match
        if not match:
            # Password-protected OOXML can use a compound container; its XML
            # cannot be verified without decrypting it. Legacy DOC shares it too.
            if kind == 'cfb' and extension in {'.doc', '.docx', '.docm'}:
                result['details']['signature_match']=None
            elif kind in {'zip','cfb'} and extension not in KNOWN_EXTENSIONS and extension != '.doc':
                result['details']['signature_match']=None
                if extension not in ACTIVE_EXTENSIONS: add('UNSUPPORTED_CONTAINER')
            else:
                add('SIGNATURE_MISMATCH','BLOCK',{'kind':'bytes','start':0,'end':min(len(data),12)})
    elif extension in set().union(*SIGNATURE_EXTENSIONS.values()) and kind=='unknown':
        result['details'].update(signature_checked=True,signature_match=False)
        add('SIGNATURE_MISMATCH','BLOCK',{'kind':'bytes','start':0,'end':min(len(data),12)})
    if header_only:
        return result
    # Exact harmless EICAR test marker, with only its permitted trailing whitespace.
    # The complete marker is deliberately not stored in this source or written to disk.
    if 68<=len(data)<=128 and all(c in b' \t\r\n\x1a' for c in data[68:]) and hashlib.sha256(data[:68]).hexdigest()=='275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f':
        add('TEST_SIGNATURE','BLOCK',{'kind':'bytes','start':0,'end':68})
    # Never search binary image/PDF/container payloads for text-like byte patterns.
    if kind!='unknown' or result['status']=='BLOCK': return result
    text=_decode(data)
    if text is None: return result
    if len(text)>MAX_HTML_CHARS:
        add('TEXT_LIMIT');return result
    stripped=text.lstrip()
    if stripped.startswith('#!') and re.match(r'#!\s*(?:/|[a-zA-Z]:)',stripped):
        result['details']['format_hint']='script'
        add('SCRIPT_HEADER','BLOCK');return result
    markup=extension in {'.html','.htm','.svg'} or bool(re.match(r'<(?:!doctype\s+html|html\b|svg\b|\?xml\b)',stripped,re.I))
    result['details']['format_hint']='svg' if extension=='.svg' or re.match(r'<svg\b',stripped,re.I) else 'html' if markup else 'text'
    if markup:
        result['details']['active_content_checked']=True
        if re.search(r'<!\s*ENTITY\b',text,re.I): add('EXTERNAL_XML')
        try:
            parser=_MarkupRisk(text,add);parser.feed(text);parser.close()
        except Exception:
            add('MARKUP_LIMIT')
        return result
    if extension not in TEXT_EXTENSIONS and extension:
        return result
    result['details']['text_commands_checked']=True
    position=0
    fenced=False
    for line in text.splitlines(keepends=True):
        current=line.strip()
        if current.startswith(('```','~~~')): fenced=not fenced
        if not fenced and len(current)<=MAX_COMMAND_LINE and not current.startswith(('#','//',';','>')):
            shell=re.match(r'^(?:powershell|pwsh)(?:\.exe)?\s+',current,re.I)
            location={'kind':'decoded_text','start':position,'end':position+len(line.rstrip())}
            if shell and re.search(r'(?:^|\s)-(?:enc(?:odedcommand)?|ec)\s+[A-Za-z0-9+/=]{16,}(?:\s|$)',current,re.I):
                add('ENCODED_COMMAND','REVIEW',location)
            download=re.match(r'^(?:(?:powershell|pwsh)(?:\.exe)?\s+.*)?(?:curl|wget|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b',current,re.I)
            if download and re.search(r'https?://',current,re.I) and re.search(r'\|\s*(?:bash|sh|zsh|iex|Invoke-Expression)\b',current,re.I):
                add('DOWNLOAD_EXECUTE','REVIEW',location)
        position+=len(line)
    return result
