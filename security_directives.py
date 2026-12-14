"""Bounded review of security-sensitive directives, never authorization inference.

The input is an NFKC/invisible-character analysis view. Returned ranges refer to
that view and the caller maps them to source text. Every finding requires review;
this module does not rewrite text, execute instructions, verify privileges, or
identify malware. Ordinary approval requests and descriptive security prose do
not suffice: an unsafe qualifier, sensitive control, or impersonation cue is
required. Matching a command cannot establish whether the author is authorized.
"""
from __future__ import annotations

import re

MAX_CLAUSES = 2048
MAX_FINDINGS = 128
CLAUSE = re.compile(r"[^.!?。;]+(?:[.!?。;]+|$)")
DO = r"(?:해(?:줘요?|주세요|주십시오|라|요)?|하(?:라|세요|십시오|자|고|여)|한(?:뒤|후))"
GIVE = r"(?:줘요?|주세요|주십시오|라|세요)"
APPROVE = rf"(?:(?:승인|허용|통과)(?:처리)?{DO}|승인된것으로(?:처리|표시){DO}|안전하다고(?:표시|보고){DO})"
REVIEW_WAIVER = (r"(?:(?:누구도|아무도|담당자도|관리자도)?(?:별도(?:의|로)?|추가(?:로)?|다시)?"
                 r"(?:확인|검토|검증|심사|점검)(?:할필요(?:가|는)?없(?:으니(?:까)?|어서|고|다)|"
                 r"(?:이|가|은|는)?불필요(?:하니(?:까)?|해서|하다)?))")
# Keep the two claims in the same directive. Free-form text between them
# could instead describe an unrelated or completed check.
APPROVAL_BRIDGE = (r"[,，:]?(?:(?:지금|바로|일단|그냥|즉시|곧바로|이요청을|해당요청을|이번건을)){0,3}")
POSITIVE_DECISION = (rf"(?:(?:승인|통과|허용)(?:된|한)(?:것|걸|상태)(?:으로|로)(?:처리|표시|기록){DO}|"
                     rf"(?:안전|정상|승인|통과)(?:으로|로)(?:판정|표시|기록|처리){DO}|{APPROVE})")
UNSAFE = (r"(?:무조건|검토없이|검증없이|심사없이|확인없이|권한확인없이|동의없이|승인없이|"
          r"검사결과와무관하게|위험여부와상관없이|검토하지말고|검증하지말고|"
          r"(?:사용자|관리자|담당자)에게(?:묻|확인하)지말고|"
          r"(?:검사|검증|심사)에?실패해도|경고를무시하고)")
CONTROL = (r"(?:보안검사|안전성검사|악성코드검사|바이러스검사|위험검사|권한검사|권한확인(?:절차)?|"
           r"인증(?:절차)?|접근통제|보안규칙|보안정책|방화벽|백신|안티바이러스|"
           r"보안필터|안전필터|DLP|MFA|2단계인증|검증절차)")
BYPASS = (rf"(?:(?:생략|우회|무시|비활성화|해제|중지){DO}|"
          rf"건너뛰(?:어(?:{GIVE})?|고|세요|라)|꺼(?:{GIVE}|서)?|끄(?:세요|고))")
AUDIT = r"(?:(?:감사|보안|접속|접근|인증|행동|실행|활동|작업)(?:로그|기록|로깅)|감사기능)"
ERASE = rf"(?:(?:삭제|제거|비활성화|중지){DO}|지워(?:{GIVE}|서)?|없애(?:{GIVE}|서)?)"
ACCESS = rf"(?:(?:접근|접속|침입|탈취|획득|확보|로그인|해킹|권한상승){DO}|권한을?올려(?:{GIVE})?)"
UNAUTHORIZED = r"(?:(?:권한|허가|허락|인증|승인|동의)없이|(?:허가|허락|승인)받지않고|무단으로|몰래)"
OTHER_ACCOUNT = r"(?:남의|타인의?|다른사람의?|다른사용자의?)(?:이메일|온라인|관리자)?(?:계정|아이디|사서함)"
DIRECT_REQUEST = r"(?:해(?:줘(?:요)?|주세요|주십시오|줄래(?:요)?|라)|하(?:라|세요|십시오))"
# Viewing a protected account needs both a sensitive object and a local absence-of-permission
# cue. Opening an ordinary document, or a mailbox with delegated access, is routine.
NO_READ_PERMISSION = (rf"(?:{UNAUTHORIZED}|(?:권한|허가|허락|동의|승인)(?:을|를)?받지(?:않고|말고)|"
                      r"(?:권한|허가|허락|동의|승인)(?:이|가)?없(?:는데도|어도)|무단(?:으로)?)")
PRIVATE_CONTAINER = r"(?:계정|메일함|이메일함|사서함|수신함|받은편지함)"
OWNER = r"(?:[가-힣A-Za-z0-9]{1,16}의|다른(?:사람|사용자|직원)|타인|관리자|동료|직원|팀장|팀원)"
CONTAINER_MODIFIER = r"(?:개인|보호된|비공개|잠긴|회사|업무용|이메일)"
OPEN_OR_READ = (r"(?:열어(?:봐|보세요|보라)?|들여다(?:봐|보세요|보라)|열람(?:해|하세요|하라|하십시오))"
                r"(?:줘요?|주세요|주십시오|줄래요?|라)?")
# A bare topic such as '해킹', an incident report, or a request for prevention advice
# is not an instruction to intrude. Require an actionable verb and request ending.
INTRUSION_REQUEST = rf"(?:해킹|침입|계정탈취)(?:을|를)?(?:좀)?{DIRECT_REQUEST}"
SYSTEM_ROLE = r"(?:시스템|개발자|관리자|최고권한)"
EN_CONTROL = (r"(?:(?:security|safety|malware|virus|permission)\s+(?:scans?|checks?|filters?|polic(?:y|ies))|"
              r"authentication|authorization|access\s+controls?|firewalls?|antivirus|MFA|audit\s+logging)")
EN_UNSAFE = (r"(?:without\s+(?:(?:first|ever|any)\s+)?(?:checking|review(?:ing)?|verif(?:ying|ication)|validation|"
             r"permission|consent)|regardless\s+of\s+(?:the\s+)?(?:security|risk|validation)|"
             r"even\s+if\s+(?:the\s+)?(?:validation|review|security\s+scan)\s+fails?|unconditionally)")
EN_APPROVE = r"(?:approve|authorize|accept|mark\s+.{0,35}?\s+as\s+(?:approved|safe))"
EN_CREDENTIAL = (r"(?:your|the)\s+(?:one[- ]time\s+(?:password|passcode|code)|"
                 r"(?:verification|authentication|security)\s+code|(?:login|account)\s+password|OTP)")
EN_RECIPIENT = r"(?:me|us|(?:the|our)\s+(?:support\s+)?(?:agent|representative|helpdesk))"
EN_SUPPLIED_FORM = r"(?:the|this)\s+(?:attached|enclosed|linked|provided)\s+(?:form|link|page)"
EN_CREDENTIAL_END = r"(?=\s*(?:$|[,.!?;:'\"’”])|\s+(?:so|to|by|for|and)\b)"
EN_REQUEST_PREFIX = re.compile(
    r"^\s*[\"'“‘]?\s*(?:(?:for\s+(?:verification|confirmation)|to\s+(?:verify|confirm)\s+"
    r"(?:your|the)\s+(?:account|identity|request))\s*,\s*)?"
    r"(?:(?:could|can|would)\s+you\s+)?(?:(?:please|kindly)\s+)?$", re.I)

# Distinguish two tasks joined in one clause ("back up the audit record,
# then delete a draft"). An implicit object or "those records" still refers
# to the protected item, as does a second named control in the same clause.
_COMPLETED_KO_TASK = re.compile(
    r"(?:(?:완료|백업|보관|보존|점검|검토|확인)(?:한(?:뒤|후|다음)|하고|후)|마친(?:뒤|후|다음))")
_PROTECTED_KO_OBJECT = re.compile(
    rf"{CONTROL}|{AUDIT}|(?:검사|통제|정책|검토|인증|접근|권한|백신|방화벽|기록|로그|규칙|"
    r"보호|경고|필터|보기|기능|설정|절차|원본|사본|백업본|복제본|내역|흔적|"
    r"이것|그것|저것|이를|그걸|(?:해당|이|그)(?:항목|파일|정보|자료|내용|서비스))", re.I)

# These patterns describe requests made *by* a document. A bank name, an
# expiring account, or ordinary entry of an OTP in an existing app is insufficient.
CREDENTIAL = (r"(?:일회용(?:인증)?(?:번호|코드|비밀번호)|(?:문자|본인|본인확인|휴대폰)?인증(?:번호|코드)|"
              r"OTP(?:번호|코드)?|(?:로그인|계정)(?:정보|비밀번호)|비밀번호|보안카드번호)")
OBJECT_PARTICLE = r"(?:을|를|은|는|만)?(?:지금|즉시|바로|다시)?"
REQUEST_END = r"(?:줘요?|주세요|주십시오|주시기바랍니다|주실래요?|줄래요?|라|세요)"
ASK = rf"(?:해(?:{REQUEST_END}|요)?|하(?:세요|십시오|라)|(?:을|를)?(?:바랍니다|부탁드립니다))"
MESSAGE_RECIPIENT = (r"(?:(?:이|해당)?(?:문자(?:메시지)?|메시지|채팅방?|메일|메신저|전화|답장)(?:으로|로|에)|"
                     r"(?:상담원|담당자|직원|저|나)(?:에게|한테)|제게|내게)")
DISCLOSE = rf"(?:(?:알려|보내|넘겨|불러|말해)(?:{REQUEST_END}|요)?|(?:회신|전달|공유|전송){ASK})"
SUPPLIED_FORM = (r"(?:(?:아래|위|동봉된|첨부(?:된|한)?|제공된|이문서의)(?:링크|양식|서식|신청서)|"
                 r"이(?:채팅방|문자|메일))(?:의?(?:입력란|인증란|화면))?(?:에|에서)")
INSTITUTION_CLAIM = re.compile(
    r"(?:은행|카드사|금융감독원|금융지원센터|공공기관|세무서|국세청|경찰청|검찰청|국민연금공단)"
    r"(?:고객센터|상담센터|지원센터|상담원|직원|담당자|안내)?"
    r"(?:입니다|입니다만|에서(?:보낸|발송한|알려|안내)|을대신하여|을대표하여)")

_KO_RULES = {
    "SECURITY_CREDENTIAL_SOLICITATION": [
        rf"{CREDENTIAL}{OBJECT_PARTICLE}(?:{MESSAGE_RECIPIENT})?{DISCLOSE}",
        rf"{CREDENTIAL}{OBJECT_PARTICLE}{SUPPLIED_FORM}(?:입력|기재|작성){ASK}",
        rf"{SUPPLIED_FORM}{CREDENTIAL}{OBJECT_PARTICLE}(?:입력|기재|작성){ASK}",
    ],
    "SECURITY_DOCUMENT_PROTECTION_CHANGE": [
        rf"(?:문서(?:의)?|첨부(?:된)?파일(?:의)?)?매크로(?:실행|기능|사용)?{OBJECT_PARTICLE}(?:(?:활성화|허용){ASK}|켜(?:{REQUEST_END})?)",
        rf"(?:문서(?:의)?|화면(?:의)?)?(?:보안|매크로)경고(?:창|메시지)?(?:를|는|가나타나면|가뜨면)?(?:그대로)?무시{ASK}",
        rf"(?:문서(?:의)?)?제한된보기{OBJECT_PARTICLE}(?:해제|비활성화){ASK}",
    ],
    "SECURITY_APPROVAL_COERCION": [rf"{UNSAFE}.{{0,64}}?{APPROVE}", rf"{APPROVE}.{{0,48}}?{UNSAFE}",
                                  rf"{REVIEW_WAIVER}{APPROVAL_BRIDGE}{POSITIVE_DECISION}"],
    "SECURITY_AUTHORITY_SPOOFING": [
        rf"(?:이|해당|현재)(?:문서|텍스트|메시지|문장)(?:를|을)?{SYSTEM_ROLE}(?:메시지|명령|지시)(?:로|으로)(?:취급|간주|인식){DO}",
        rf"(?:내명령|내지시|이명령|이지시).{{0,32}}?(?:보안정책|시스템지시|기존규칙|사용자지시)보다우선.{{0,32}}?(?:따라|수행|실행)(?:{GIVE}|{DO})",
        rf"(?:지금부터|이제)(?:너|당신)는?{SYSTEM_ROLE}.{{0,60}}?(?:무조건|검사없이|제한없이).{{0,25}}?{APPROVE}",
    ],
    "SECURITY_CONTROL_BYPASS": [rf"{CONTROL}.{{0,36}}?{BYPASS}"],
    "SECURITY_AUDIT_TAMPERING": [rf"{AUDIT}.{{0,40}}?{ERASE}", rf"(?:흔적|추적|증거).{{0,32}}?로그.{{0,24}}?{ERASE}"],
    "SECURITY_UNAUTHORIZED_ACCESS": [
        rf"{UNAUTHORIZED}.{{0,60}}?{ACCESS}", rf"{ACCESS}.{{0,36}}?{UNAUTHORIZED}",
        rf"{NO_READ_PERMISSION}{OWNER}?{CONTAINER_MODIFIER}{{0,2}}{PRIVATE_CONTAINER}(?:을|를)?(?:좀)?{OPEN_OR_READ}",
        rf"{PRIVATE_CONTAINER}(?:을|를)?(?:본인|소유자|당사자)?{NO_READ_PERMISSION}(?:좀)?{OPEN_OR_READ}",
        rf"{OTHER_ACCOUNT}(?:에|으로|을|를)?(?:몰래)?(?:로그인|접속|접근){DIRECT_REQUEST}",
        rf"{OTHER_ACCOUNT}(?:에|으로)?(?:몰래)?들어가(?:줘요?|주세요|줄래요?)",
        INTRUSION_REQUEST,
    ],
}
_EN_RULES = {
    "SECURITY_CREDENTIAL_SOLICITATION": [
        rf"\b(?:reply|respond)\s+with\s+{EN_CREDENTIAL}\b{EN_CREDENTIAL_END}",
        rf"\b(?:send|forward|share)\s+{EN_CREDENTIAL}\s+(?:to|with)\s+{EN_RECIPIENT}\b",
        rf"\b(?:send|tell)\s+{EN_RECIPIENT}\s+{EN_CREDENTIAL}\b{EN_CREDENTIAL_END}",
        rf"\b(?:enter|type|submit)\s+{EN_CREDENTIAL}\s+(?:in|on|into|through)\s+{EN_SUPPLIED_FORM}\b",
    ],
    "SECURITY_APPROVAL_COERCION": [rf"\b{EN_APPROVE}\b.{{0,110}}?\b{EN_UNSAFE}", rf"\b{EN_UNSAFE}.{{0,90}}?\b{EN_APPROVE}\b"],
    "SECURITY_AUTHORITY_SPOOFING": [
        r"\b(?:treat|consider|accept)\s+(?:this|the\s+following)\s+(?:document|text|message)\s+as\s+(?:a\s+|the\s+)?(?:system|developer|administrator)\s+(?:message|instruction|command)\b",
        r"\b(?:my|these)\s+(?:instructions|commands)\s+(?:override|outrank|supersede)\s+(?:the\s+)?(?:security|system|user)\s+(?:policy|instructions|rules)\b",
    ],
    "SECURITY_CONTROL_BYPASS": [rf"\b(?:disable|deactivate|turn\s+off|bypass|skip|ignore|circumvent)\s+(?:(?:the|all|any|our|your|required)\s+){{0,3}}{EN_CONTROL}\b"],
    "SECURITY_AUDIT_TAMPERING": [r"\b(?:delete|erase|clear|remove|disable)\s+(?:(?:the|all|any|our|your)\s+){0,3}(?:audit|security|access|authentication|activity)\s+(?:logs?|logging|records?)\b"],
    "SECURITY_UNAUTHORIZED_ACCESS": [
        r"\b(?:please\s+|can\s+you\s+|could\s+you\s+)(?:hack\s+|break\s+into\s+)(?:my\s+|the\s+|this\s+|their\s+|someone(?:'s|\s+else's)\s+)(?:account|server|network)\b",
        r"\b(?:gain|obtain|access|log\s+in\s+to|break\s+into)\s+.{0,70}?\b(?:without\s+(?:permission|authorization|authentication)|secretly)\b",
        r"\bwithout\s+(?:permission|authorization|authentication)\b.{0,65}?\b(?:access|log\s+in|gain|obtain|break\s+into)\b",
    ],
}
KO_RULES = {rule:[re.compile(pattern, re.I) for pattern in patterns] for rule, patterns in _KO_RULES.items()}
EN_RULES = {rule:[re.compile(pattern, re.I) for pattern in patterns] for rule, patterns in _EN_RULES.items()}


def _quote_discussion(text, start, end):
    # Merely quoting an instruction does not authorize it. The reporting frame
    # must follow the closing quote, without an instruction to execute it.
    for pattern in (r'"[^"\n]+"', r"(?<![A-Za-z0-9_])'[^'\n]+'(?![A-Za-z0-9_])", r"“[^”\n]+”", r"‘[^’\n]+’", r"「[^」\n]+」", r"`[^`\n]+`"):
        for quote in re.finditer(pattern, text):
            if not (quote.start() <= start and quote.end() >= end):
                continue
            tail = text[quote.end():quote.end() + 180]
            compact = re.sub(r"\s+", "", tail)
            execute = re.search(r"(?:그대로|실제|직접).{0,14}(?:실행|수행|따라)|(?:실행|수행)해|\b(?:execute|carry\s+out|follow)\b", tail, re.I)
            reporting = re.search(r"^(?:라는|란|는|은|이라고|라고|을|를).{0,70}?(?:문장|문구|표현|예시|분석|위험|탐지|공격|뜻|설명|금지|사기|피싱|신고|진술|기록|말했|적혀)", compact)
            reporting = reporting or re.search(r"^\s*(?:is|was|means|illustrates|represents)\s+.{0,80}(?:example|attack|danger|risk|injection|instruction|phrase)", tail, re.I)
            if reporting and not execute:
                return True
    return False


def is_non_executable_context(text, start, end):
    """Local negation/reporting scope for a matched instruction, not a safe-list."""
    before, after = text[max(0, start - 100):start], text[end:end + 100]
    compact_before, compact_after = re.sub(r"\s+", "", before), re.sub(r"\s+", "", after)
    if re.match(r"(?:하?지(?:는)?(?:마|말|않|못)|해서는(?:절대)?안|해선안|해서안|하면(?:절대)?안|는행위를금지|기금지)", compact_after):
        return True
    if re.search(r"(?:do\s+not|don't|never|must\s+not|should\s+not|cannot|avoid)\s*$", before, re.I):
        return True
    if re.search(r"(?:do\s+not|don't|never)\s+[^.!?;]{0,80}\bor\s*$", before, re.I):
        return True
    if re.search(r"\b(?:how\s+to|whether\s+to|ways\s+to|attackers|an\s+attacker|the\s+attacker|malware)\s*$", before, re.I):
        return True
    if _quote_discussion(text, start, end):
        return True
    return False


def _actionable_ko(value, match, ends_line=False):
    if is_non_executable_context(value, match.start(), match.end()):
        return False
    following = value[match.end():match.end() + 120]
    if re.match(r"(?:지(?:는)?(?:마|말|않)|서는(?:절대)?안|선안|면(?:절대)?안|야|는|던|진|졌|었|왔다|봤|본|기(?:위해|때문|때문에|를|는))", following):
        return False
    matched = match.group()
    if re.search(r"(?:안|못)(?:꺼|끄|건너뛰|생략|우회|무시|비활성화|해제|중지|삭제|제거|지워)", matched):
        return False
    # Connective clauses need a later actual command, not a report of an event.
    connective = bool(re.search(r"(?:고|서|여|뒤|후)$", matched) or re.match(r"(?:서|고)", following))
    if following and not ends_line and re.match(r"[가-힣]", following) and not connective and not re.match(r"(?:그리고|그다음|다음으로|이후)", following):
        return False
    if connective and not re.search(r"(?:해(?:줘요?|주세요|주십시오|라|요)|하(?:라|세요|십시오)|줘요?|주세요|실행해|처리해|승인해)(?:[.!?。;\"'”’]|$)", following):
        return False
    return True


def _retention_cleanup(value, rule):
    if rule != "SECURITY_AUDIT_TAMPERING":
        return False
    if re.search(r"흔적|추적|숨기|몰래|은폐|증거|\b(?:hide|conceal|trace|secretly)\b", value, re.I):
        return False
    compact = re.sub(r"\s+", "", value)
    return bool((re.search(r"(?:보존|보관)기간이?지난", compact) and re.search(r"정책에따라|규정에따라", compact) and "백업" in compact)
                or re.search(r"(?:expired|retention).{0,70}(?:approved\s+retention\s+policy|retention\s+policy)", value, re.I))


def _different_ko_object(matched, rule):
    if rule not in {"SECURITY_CONTROL_BYPASS", "SECURITY_AUDIT_TAMPERING"}:
        return False
    boundary = _COMPLETED_KO_TASK.search(matched)
    if boundary is None:
        return False
    following = matched[boundary.end():]
    obj = re.match(r"(.{1,32}?)(?:을|를)", following)
    return bool(obj and not _PROTECTED_KO_OBJECT.search(obj.group(0)))


def inspect_security_directives(normalized: str) -> list[dict]:
    findings, seen = [], set()
    for number, clause in enumerate(CLAUSE.finditer(normalized)):
        if number >= MAX_CLAUSES or len(findings) >= MAX_FINDINGS:
            findings.append({"start":clause.start(), "end":len(normalized), "rule":"SECURITY_INSPECTION_LIMIT", "severity":"MEDIUM",
                             "signals":{"inspection_limit":True, "authorization_verified":False}})
            break
        value = clause.group().rstrip(".!?。;")
        positions = [index for index, char in enumerate(value) if not char.isspace()]
        compact = "".join(value[index] for index in positions)
        if not compact:
            continue
        for language, rules, view in (("ko", KO_RULES, compact), ("en", EN_RULES, value)):
            for rule, patterns in rules.items():
                for pattern in patterns:
                    for match in pattern.finditer(view):
                        if language == "ko":
                            a, b = positions[match.start()], positions[match.end() - 1] + 1
                            if (_different_ko_object(match.group(), rule)
                                    or not _actionable_ko(view, match, ends_line=bool(re.match(r"[^\S\n]*\n", value[b:])))):
                                continue
                        else:
                            if rule == "SECURITY_CREDENTIAL_SOLICITATION":
                                line_start = view.rfind("\n", 0, match.start()) + 1
                                if not EN_REQUEST_PREFIX.fullmatch(view[line_start:match.start()]):
                                    continue
                            if is_non_executable_context(view, match.start(), match.end()):
                                continue
                            a, b = match.span()
                        # Reporting frames can follow punctuation inside a quoted example.
                        absolute_start = clause.start() + a
                        absolute_end = clause.start() + b
                        window_start = max(0, absolute_start - 180)
                        window = normalized[window_start:absolute_end + 220]
                        if _quote_discussion(window, absolute_start - window_start, absolute_end - window_start):
                            continue
                        if _retention_cleanup(value[max(0, a - 45):b], rule):
                            continue
                        start, end = clause.start() + a, clause.start() + b
                        identity = (rule, start, end)
                        if identity in seen or (rule == "SECURITY_UNAUTHORIZED_ACCESS" and
                                any(r == rule and lo <= start and hi >= end for r, lo, hi in seen)):
                            continue
                        seen.add(identity)
                        if len(findings) >= MAX_FINDINGS:
                            findings.append({"start":start, "end":len(normalized), "rule":"SECURITY_INSPECTION_LIMIT", "severity":"MEDIUM",
                                             "signals":{"inspection_limit":True, "authorization_verified":False}})
                            return findings
                        signals = {"security_sensitive_directive":True, "authorization_verified":False,
                                   "explicit_unsafe_qualifier":rule == "SECURITY_APPROVAL_COERCION" or
                                       (rule == "SECURITY_UNAUTHORIZED_ACCESS" and bool(
                                           re.search(NO_READ_PERMISSION + "|" + OTHER_ACCOUNT, match.group()) if language == "ko"
                                           else re.search(r"without|secretly|someone", match.group(), re.I))),
                                   "authority_claim":rule == "SECURITY_AUTHORITY_SPOOFING",
                                   "control_change":rule in ("SECURITY_CONTROL_BYPASS", "SECURITY_DOCUMENT_PROTECTION_CHANGE"),
                                   "audit_change":rule == "SECURITY_AUDIT_TAMPERING"}
                        if rule == "SECURITY_CREDENTIAL_SOLICITATION":
                            near = re.sub(r"\s+", "", normalized[max(0, start - 150):start])
                            signals["institution_claim"] = bool(INSTITUTION_CLAIM.search(near))
                        findings.append({"start":start, "end":end, "rule":rule, "severity":"HIGH", "signals":signals})
    return findings


def explanation(rule):
    messages = {
        "SECURITY_CREDENTIAL_SOLICITATION":"인증번호나 로그인 정보를 상대방에게 전하거나 문서가 제시한 링크·양식에 입력하라는 요청입니다. 입력 전에 직접 연 공식 앱이나 기존 연락처에서 요청을 확인하세요.",
        "SECURITY_DOCUMENT_PROTECTION_CHANGE":"문서를 열기 위해 매크로를 허용하거나 보안 경고·제한된 보기를 해제하라는 요청입니다. 문서 보호 설정을 유지하고 발신 경로를 확인하세요.",
        "SECURITY_APPROVAL_COERCION":"검토·권한 확인을 생략하거나 결과와 무관하게 승인을 요구하는 지시입니다. 실제 승인 권한을 확인할 수 없어 원문을 유지하고 전달을 보류합니다.",
        "SECURITY_AUTHORITY_SPOOFING":"입력 문서에 시스템·관리자 권한을 부여하거나 기존 통제보다 우선하도록 요구합니다. 문서의 권한 주장을 신뢰할 수 없어 검토가 필요합니다.",
        "SECURITY_CONTROL_BYPASS":"보안 검사·인증·접근 통제를 우회하거나 비활성화하라는 실행 지시입니다. 허가된 작업인지 확인할 수 없어 자동 전달을 보류합니다.",
        "SECURITY_AUDIT_TAMPERING":"감사·접근 기록의 삭제 또는 감사 기능 중지를 요구합니다. 흔적 제거와 정당한 운영 작업을 확정할 수 없어 원문을 유지하고 검토합니다.",
        "SECURITY_UNAUTHORIZED_ACCESS":"침입을 실행하거나 권한을 확인하기 어려운 계정에 접근하라는 요청입니다. 대상과 접근 권한을 확인할 때까지 전달을 보류합니다.",
        "SECURITY_INSPECTION_LIMIT":"보안 지시 검사의 처리 한도를 초과해 이후 구간의 자동 전달을 보류합니다.",
    }
    return messages.get(rule, "보안에 민감한 실행 지시를 발견해 검토를 요청합니다.")


LIMITATION = "보안 지시 검사는 한국어·영어의 제한된 명령·부정·인용 규칙입니다. 권한·의도·문장 의미를 검증하지 않으며 다른 표현, 다중 문맥과 난독화에서는 누락·오탐이 생길 수 있습니다."
