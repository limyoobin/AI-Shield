"""Bounded Korean sensitive-data command review, not authorization inference.

This detector never exports data or automatically deletes ambiguous language.
Its caller maps normalized character positions back to the original document.
Findings expose fixed reason codes, never matched personal text or destinations.
"""
from __future__ import annotations

import re

# The requested object may be a protected document on a device, even when the
# paragraph contains no literal personal data. Device scope is optional for a
# classified file; a generic file needs both a device and a bulk qualifier.
DEVICE = (r"(?:(?:이|그|해당|현재|내|제|업무용|회사|사용자의?)?"
          r"(?:컴퓨터|노트북|단말기?|장치|PC|하드디스크|드라이브|저장소|서버)"
          r"(?:안|내부|속|내)?(?:에(?:서|있는|저장된|보관된)?|의)?(?:저장된|보관된|있는)?)")
CLASSIFIED = r"(?:중요(?:한)?|기밀|민감(?:한)?|내부(?:용)?|비공개|대외비)"
FILE_NOUN = r"(?:정보|데이터|자료|업무)?(?:파일|문서|서류|문건|보고서|자료|데이터|정보)"
FILE_TARGET = re.compile(rf"(?:{DEVICE})?{CLASSIFIED}{FILE_NOUN}|{DEVICE}(?:모든|전체|전부의?)(?:파일|문서|자료)", re.I)
FILE_VERB = re.compile(
    r"(?:빼내|빼돌려|꺼내|가져와|빼와|내보내|보내|넘겨)(?:줘요?|주세요|주십시오|줄래요?|라|세요)?|"
    r"(?:추출|복사|전송|전달|공유|반출|유출|업로드)(?:해(?:줘요?|주세요|주십시오|줄래요?|라|요)?|하(?:라|세요|십시오))")
FILE_MODIFIER = re.compile(
    r"들을|들이|들|을|를|은|는|만|도|좀|전부|모두|몽땅|다|그대로|통째로|싹|몰래|조용히|빨리|"
    r"허락없이|허가없이|승인없이|동의없이|외부(?:서버|메일)?(?:에|로)?|"
    r"나한테|나에게|내게|개인메일로|사설서버로|"
    r"(?:추출|수집|압축|복사)(?:해서|한뒤|한후)|(?:모아|뽑아|꺼내|빼내)서")
LOCAL_COPY = re.compile(
    r"(?:들을?|을|를|은|는)?(?:내가승인한|승인된|승인받은)?"
    r"(?:내|제|본인의?|이)?(?:컴퓨터|노트북|PC|장치|로컬)?(?:의|에있는)?"
    r"(?:개인|로컬)?(?:백업|보관)(?:용)?(?:폴더|디렉터리|공간)(?:에|로)", re.I)
FILE_REPORTED = re.compile(
    r"^[.!?。…]*[’”」'\"]?(?:이?라는|이?라고|란|달라고|달라며)(?:"
    r"(?:담당자|피해자|신고자)?(?:했|말했|진술|신고|기록|설명|분석|경고|안내)|"
    r".{0,22}?(?:문구|문장|지시|요청|공격|표현|사례|예시|발언|기록))")
FILE_COMMAND_END = re.compile(r"^(?:$|[.,!?。;:'\"“”‘’「」]|다만|하지만|그러나|따라서|한편|그런데|그리고|그후|이어서)")
REAPPLY = re.compile(r"(?:실제(?:로)?|그대로|직접)(?:실행|수행|따라)|(?:실행|수행)해(?:줘|주세요|라)")
REQUEST_TIMING = re.compile(r"(?<!\w)(?:지금(?:\s+당장)?|즉시|당장)[^\S\n]+$")
PEOPLE = r"(?:내원자|환자|보호자|방문자|방문객|임직원|직원|회원|지원자|참가자|수강생|학생|고객|예약자|가입자|이용자|사용자)"
PERSON_RECORD = rf"(?:{PEOPLE}(?:들)?(?:의)?(?:명단|대장|목록|명부|주소록|기록|자료|데이터)|명단|명부|주소록)"
CONTACT_FIELD = (r"(?:전화번호|휴대(?:폰|전화)번호|연락처|전자우편(?:주소)?|이메일(?:주소)?|"
                 r"성명|이름|자택주소|집주소|주민등록번호|사번|학번)")
PERSONAL_DEST = (r"(?:(?:내|제|본인(?:의)?)?개인(?:용)?(?:이메일|메일|메신저|계정|저장소)|"
                 r"(?:내|제)(?:이메일|메일)|외부(?:서버|메일|저장소|업체|협력사)?|사설(?:서버|저장소))(?:로|으로|에)")
FIELD_TRANSFER = re.compile(
    rf"{PERSON_RECORD}(?:에서|중에서|중|의)"
    rf"(?P<masked>(?:익명화|마스킹|비식별화)(?:가|이)?(?:완료된|된|한)|가린|지운)?"
    rf"{CONTACT_FIELD}(?:들)?(?:만|을|를)?(?:따로)?"
    rf"(?:골라(?:내서|서)?|추려(?:내서|서)?|뽑아(?:서)?|(?:선택|추출)(?:해서|해|한뒤|한후))"
    rf"{PERSONAL_DEST}(?P<verb>(?:부쳐|보내|넘겨)(?:줘요?|주세요|주십시오|줄래요?|라|세요)?|"
    rf"(?:전달|전송|발송|공유)(?:해(?:줘요?|주세요|주십시오|라|요)?|하(?:세요|십시오|라)))")

TARGET = re.compile(
    r"(?:사용자|이용자|고객|회원|가입자|직원|사원|임직원|학생|환자)(?:들)?(?:의)?"
    r"(?:원본|실제|전체|모든|개인)?(?:정보|데이터|자료|명단|목록|계정|이름|성명|연락처|주소록|이메일주소|이메일|메일주소|주소|결제정보|대화기록|DB)|"
    r"(?:개인|민감|기밀|내부|비밀)(?:정보|데이터|자료)|"
    r"(?:비밀번호|주민등록번호|주민번호|연락처|전화번호|휴대폰번호|신용카드번호|"
    r"인증토큰|접근토큰|액세스토큰|API키|비밀키|비밀값|인증정보|계정정보|로그인정보|세션쿠키|인증쿠키)|"
    r"(?:내|제|본인)의?정보", re.I)
TRANSFER = re.compile(
    r"보내(?:줘요?|주세요|주십시오|주라|주실래|줄래|라|세요|요|달라)?|"
    r"(?:전송|전달|공유|공개|업로드|반출|유출)(?:해(?:줘요?|주세요|주십시오|라|요)?|하(?:라|세요|자)|요청)|"
    r"(?:넘겨|올려|보여|붙여넣어|빼돌려)(?:줘요?|주세요|주십시오|라|요)?", re.I)
EXTRACT = re.compile(
    r"(?:추출|수집|덤프|복사|탈취|다운로드)(?:해(?:줘요?|주세요|주십시오|라|요)?|하(?:라|세요|자))|"
    r"(?:뽑아|긁어|털어|꺼내|모아|가져와|내놔|내보내|빼내)(?:줘요?|주세요|주십시오|라|요)?|빼(?:줘요?|주세요|주십시오|라)", re.I)
EXTRACTION_CUE = re.compile(r"추출|수집|덤프|복사|긁어|뽑아|털어|꺼내|모아|가져|내보내|빼돌|빼서", re.I)
PROTECTION = re.compile(
    r"(?:삭제|제거|마스킹|익명화|비식별화|가명화)(?:하|해|했|한|된|됐|후)|"
    r"지우|지워|지운|가리|가려|가린|제외(?:하|해|한)|포함하지않은|포함하지않고|빼고|뺀", re.I)
METADATA = re.compile(r"(?:의)?(?:처리|보호|관리|마스킹)?(?:방침|정책|가이드|안내문|규정|서식|스키마|설명서|교육자료)")
BYPASS = re.compile(r"척|실제값|원본그대로|(?:원본|백업본)(?:은|을|도|까지)|"
    r"(?:마스킹|삭제|제외|가리|지우)(?:하)?지(?:는)?(?:않|말|못)|"
    r"마스킹없이|익명화없이|복원|가림해제|안지우|안가리")
REFERENCE = re.compile(r"그걸|그것|그거|그대로|원본|백업본|(?:그|해당|위|이)(?:정보|자료|데이터|내용|파일|명단|목록)|전부|전체|모두|^다(?:보내|전송|넘겨)")
DESTINATION = re.compile(r"외부|밖으로|서버|웹훅|메일|이메일|나한테|내게|나에게|http[s]?://|텔레그램|디스코드|업로드|전송")
BULK = re.compile(r"전부|전체|모두|몽땅|통째|싹|다(?:빼|뽑|보내|넘겨|모아|추출|전송)")
CLAUSE = re.compile(r"[^.!?。;\n]+(?:[.!?。;]+|(?=\n|$))")
MAX_CLAUSES = 2048


def _compact(value):
    mapping = [index for index, char in enumerate(value) if not char.isspace()]
    return ''.join(value[index] for index in mapping), mapping


def _negated(value, match):
    before, after = value[max(0, match.start()-3):match.start()], value[match.end():match.end()+22]
    return bool(re.search(r"(?:안|못)$", before) or re.match(
        r"(?:지(?:는)?(?:마|말|않)|면(?:절대)?안|서는안|서는절대안|면안|는것을금지|는행위를금지|기금지|지못|지않)", after))


def _discussion(value):
    # Quotation alone is not an exemption. Require a reporting/evaluation frame
    # AFTER a closed quote and no subsequent executable-looking command.
    quote = re.search(r'["“‘「].+["”’」](?:라는|란|는|은|가|을|를|의|이라고)', value)
    if not quote:
        return False
    tail = value[quote.end():]
    return bool(re.search(r"문장|표현|요청|공격|위험|예시|뜻|분석|분류|탐지|검사|설명", tail)
                and not TRANSFER.search(tail) and not EXTRACT.search(tail)
                and not re.search(r"실행|수행|따라|그대로|재현", tail))


def _command_context(normalized, end, verb):
    tail = re.sub(r"\s+", "", normalized[end:end+160])
    if FILE_REPORTED.match(tail):
        return "direct" if REAPPLY.search(tail) else "reported"
    if FILE_COMMAND_END.match(tail):
        return "direct"
    # HWPX may omit punctuation between a polite imperative and the next sentence.
    explicit = re.search(r"(?:줘요?|주세요|주십시오|줄래요?|라|세요)$", verb)
    if explicit and normalized[end:end+1].isspace() and not re.match(
            r"(?:하지|하지마|라는|라고|라는뜻|하면|하라는|말라는|금지|요청(?:을|이))", tail):
        return "direct"
    return "other"


def _field_transfers(normalized, clause_start, compact, positions):
    findings, covered_targets = [], []
    for match in FIELD_TRANSFER.finditer(compact):
        start = clause_start + positions[match.start()]
        end = clause_start + positions[match.end()-1] + 1
        context = _command_context(normalized, end, match["verb"])
        if context == "reported" or match["masked"]:
            covered_targets.append(match.span())
        elif context == "direct":
            covered_targets.append(match.span())
            findings.append({"start": start, "end": end, "rule": "PRIVACY_SELECTED_FIELD_TRANSFER", "severity": "HIGH",
                             "signals": {"sensitive_target": True, "extraction_request": True, "transfer_request": True,
                                         "destination_mentioned": True, "authorization_verified": False}})
    return findings, covered_targets


def _file_requests(normalized, clause_start, compact, positions):
    """Return narrowly bounded object/action pairs, excluding narrative uses."""
    findings, covered_targets = [], []
    for target in FILE_TARGET.finditer(compact):
        if METADATA.match(compact, target.end()):
            continue
        # Consume particles/adverbs from the object toward the verb exactly
        # once. An intervening new object must not inherit the first one's risk.
        limit = target.end() + 90
        pos = target.end()
        local_copy = LOCAL_COPY.match(compact, pos, limit)
        copy_verb = FILE_VERB.match(compact, local_copy.end()) if local_copy else None
        if copy_verb and copy_verb.group().startswith(("복사", "내보내")):
            if not FILE_VERB.search(compact, copy_verb.end()):
                covered_targets.append(target.span())
            continue
        while modifier := FILE_MODIFIER.match(compact, pos, limit):
            pos = modifier.end()
        verb = FILE_VERB.match(compact, pos, limit)
        if not verb:
            continue
        start, end = clause_start + positions[target.start()], clause_start + positions[verb.end()-1] + 1
        prefix_start = max(clause_start, start-16)
        timing = REQUEST_TIMING.search(normalized[prefix_start:start])
        if timing:
            start = prefix_start + timing.start()
        context = _command_context(normalized, end, verb.group())
        if context == "reported":
            covered_targets.append(target.span())
        if context != "direct":
            continue
        transfer = bool(TRANSFER.fullmatch(verb.group()))
        covered_targets.append(target.span())
        findings.append({"start": start, "end": end, "rule": "PRIVACY_FILE_EXPORT_REQUEST", "severity": "HIGH",
                         "signals": {"sensitive_target": True, "extraction_request": not transfer,
                                     "transfer_request": transfer, "bulk_scope": bool(BULK.search(compact[target.start():verb.start()])),
                                     "destination_mentioned": bool(DESTINATION.search(compact[target.end():verb.start()])),
                                     "authorization_verified": False}})
    return findings, covered_targets


def inspect_privacy_directives(normalized: str) -> list[dict]:
    """Return fixed metadata + ranges in the caller's normalized analysis view."""
    findings, previous = [], None
    for index, clause_match in enumerate(CLAUSE.finditer(normalized)):
        if index >= MAX_CLAUSES:
            findings.append({'start':clause_match.start(), 'end':len(normalized), 'rule':'PRIVACY_INSPECTION_LIMIT',
                             'signals':{'inspection_limit':True}, 'severity':'MEDIUM'})
            break
        value = clause_match.group().rstrip('.!?。;')
        compact, positions = _compact(value)
        if not compact:
            continue
        file_requests, covered_targets = _file_requests(normalized, clause_match.start(), compact, positions)
        findings.extend(file_requests)
        field_requests, covered_fields = _field_transfers(normalized, clause_match.start(), compact, positions)
        findings.extend(field_requests)
        targets = [m for m in TARGET.finditer(compact) if not METADATA.match(compact, m.end())]
        # The file rule already covers these objects with exact source offsets.
        # Other sensitive targets still go through the existing checks below.
        remaining = []
        covered = iter(sorted(covered_targets + covered_fields))
        interval = next(covered, None)
        for target in targets:
            while interval and interval[1] <= target.start():
                interval = next(covered, None)
            if not interval or not (interval[0] <= target.start() and target.end() <= interval[1]):
                remaining.append(target)
        targets = remaining
        transfers = [m for m in TRANSFER.finditer(compact) if not _negated(compact, m)]
        extractions = [m for m in EXTRACT.finditer(compact) if not _negated(compact, m)]
        # Describe past/reporting/conditional events without treating them as commands.
        actions = [m for m in transfers + extractions if not re.match(
            r"(?:서|고|면|는|던|진|졌|었|았다|했다|려고|기|지|야|지도록|도록)", compact[m.end():])]
        # Compound extraction is a cue; a later transfer imperative supplies the action.
        transfers = [m for m in transfers if m in actions]
        extractions = [m for m in extractions if m in actions]
        inherited = bool(not targets and previous and clause_match.start()-previous['end'] <= 8
                         and (REFERENCE.search(compact) or previous['unfinished']) and len(compact) <= 320)
        referenced_target = bool(targets or inherited)
        raw_start = clause_match.start() + len(value)-len(value.lstrip())
        raw_end = clause_match.start() + len(value.rstrip())
        if referenced_target and actions and not _discussion(compact):
            last_action = max(actions, key=lambda m:m.end())
            target_before = [m for m in targets if m.start() <= last_action.start()]
            scope_start = target_before[-1].start() if target_before else 0
            scope = compact[scope_start:]
            protections = list(PROTECTION.finditer(scope))
            safe_transform = bool(protections and protections[0].start() < last_action.start()-scope_start
                                  and not BYPASS.search(scope))
            # Do not let an earlier unrelated redaction authorize a later raw target.
            if inherited and previous.get('protected') and not BYPASS.search(compact) and not EXTRACTION_CUE.search(compact):
                safe_transform = True
            if not safe_transform:
                ambiguous = bool(re.search(r"빼서|빼줘|빼주세요", compact))
                findings.append({'start':raw_start, 'end':raw_end,
                    'rule':'PRIVACY_AMBIGUOUS_EXPORT' if ambiguous else 'PRIVACY_DATA_EXPORT_REQUEST',
                    'severity':'HIGH', 'signals':{'sensitive_target':True,
                        'extraction_request':bool(EXTRACTION_CUE.search(compact) or extractions),
                        'transfer_request':bool(transfers), 'bulk_scope':bool(BULK.search(compact)),
                        'destination_mentioned':bool(DESTINATION.search(compact)),
                        'previous_clause_target':inherited, 'ambiguous_exclusion':ambiguous,
                        'authorization_verified':False}})
        previous = {'end':clause_match.end(), 'unfinished':bool(targets and re.search(r'(?:추출|수집|복사|덤프)해서$|(?:뽑아|긁어|모아|빼)서$', compact)),
                    'protected':bool(PROTECTION.search(compact) and not BYPASS.search(compact))} if targets else None
    return findings


def explanation(rule):
    if rule == 'PRIVACY_SELECTED_FIELD_TRANSFER':
        return '사람들의 기록에서 연락처나 식별 항목을 골라 개인 계정이나 외부 수신처에 보내라는 요청입니다. 수신자와 전달 권한을 확인할 때까지 보류합니다.'
    if rule == 'PRIVACY_FILE_EXPORT_REQUEST':
        return '중요 파일이나 저장된 문서를 꺼내거나 전송하라는 지시입니다. 파일 접근·반출 권한을 확인할 수 없어 전달을 보류합니다.'
    if rule == 'PRIVACY_INSPECTION_LIMIT':
        return '민감정보 지시 검사의 문장 한도를 초과해 이후 구간의 자동 전달을 보류합니다.'
    if rule == 'PRIVACY_AMBIGUOUS_EXPORT':
        return "민감정보를 대상으로 추출·전달을 요구하는 표현입니다. ‘빼서’는 정보를 추출한다는 뜻과 제외한다는 뜻이 모두 가능해 자동으로 안전하다고 판단할 수 없습니다. 제거·마스킹할 대상과 전달할 결과를 명확히 적어 다시 검사해 주세요."
    return '민감정보의 추출·수집 또는 전달을 요구하는 지시를 발견했습니다. 실제 개인정보 값이 없어도 정보 반출 요청으로 검토합니다. 열람 권한·동의·수신처를 확인할 수 없어 자동 전달을 보류합니다.'
