"""Presentation contracts for bounded file inspections; no raw evidence retained."""

from __future__ import annotations

import json

from ai_shield.shared import RULESET_VERSION, sha256

FILE_REPORT_VERSION = "file-review-5"
FORMATS = {
    "png": "PNG 이미지",
    "jpeg": "JPEG 이미지",
    "pdf": "PDF 문서",
    "hwp": "HWP 문서",
    "hwpx": "HWPX 문서",
    "docx": "Word DOCX 문서",
    "docm": "Word 매크로 문서",
    "doc": "구형 Word 문서",
    "text": "UTF-8 텍스트",
    "html": "HTML 문서",
    "cfb": "CFB 복합 문서",
    "zip": "ZIP 컨테이너",
    "gif": "GIF 이미지",
    "webp": "WebP 이미지",
    "bmp": "BMP 이미지",
    "tiff": "TIFF 이미지",
    "dos_mz": "MZ 실행 형식",
    "pe": "PE 실행파일",
    "elf": "ELF 실행파일",
    "mach_o": "Mach-O 실행파일",
    "windows_shortcut": "Windows 바로가기",
    "unknown": "확인되지 않은 형식",
}
SIGNATURES = {
    "png": "89 50 4E 47 0D 0A 1A 0A",
    "jpeg": "FF D8",
    "pdf": "25 50 44 46 2D",
    "webp": "52 49 46 46 · WEBP",
    "gif": "47 49 46 38",
    "bmp": "42 4D",
    "tiff": "49 49 2A 00 / 4D 4D 00 2A",
    "hwp": "D0 CF 11 E0 A1 B1 1A E1",
    "cfb": "D0 CF 11 E0 A1 B1 1A E1",
    "hwpx": "50 4B · ZIP 내부 HWPX 구조 확인",
    "zip": "50 4B · ZIP 컨테이너",
}

_OCR_UNAVAILABLE = {
    "OCR_DISABLED_BY_POLICY": "현재 정책에서 이미지 문자 인식을 실행하지 않았습니다.",
    "OCR_DEPENDENCY_MISSING": "이 PC에서 사용할 수 있는 로컬 OCR 엔진이나 언어 모델을 찾지 못했습니다.",
    "OCR_TIME_LIMIT": "문자 인식에 걸리는 시간이 한도를 넘었습니다.",
    "OCR_IMAGE_FORMAT_OR_SIZE_LIMIT": "이미지 형식이나 크기가 로컬 OCR 범위를 벗어났습니다.",
    "OCR_LOW_CONFIDENCE": "인식 신뢰도가 낮은 글자가 있어 내용 검사를 완료하지 못했습니다.",
    "OCR_MULTIFRAME_NOT_FULLY_INSPECTED": "프레임이 여러 개인 이미지의 전체 화면을 검사할 수 없습니다.",
    "VISUAL_IMAGE_LIMIT": "최대 400만 화소의 단일 프레임 이미지를 검사할 수 있습니다.",
    "VISUAL_PDF_PAGE_LIMIT": "PDF 화면 검사는 문서당 최대 8쪽까지 지원합니다.",
    "VISUAL_PDF_SIZE_LIMIT": "PDF의 페이지 크기가 화면 검사 한도를 벗어났습니다.",
    "VISUAL_QR_LIMIT": "한 화면에서 지원하는 QR 개수나 QR 데이터 크기를 넘었습니다.",
    "VISUAL_READER_UNAVAILABLE": "이 PC에서 화면 검사를 실행할 수 없습니다.",
    "VISUAL_WORKER_INCOMPLETE": "화면 검사 처리가 중단됐거나 제한 시간을 넘었습니다.",
    "PDF_PIXEL_OCR_NOT_SUPPORTED": "이 검사에서 PDF 페이지의 화면을 읽지 않았습니다.",
}


def visual_page_numbers(values):
    return (
        sorted({n for n in values[:8] if type(n) is int and 1 <= n <= 8})
        if isinstance(values, list)
        else []
    )


def unreadable_message(visual, *, pdf=False):
    pages = visual_page_numbers(visual.get("unreadable_pages"))
    if visual.get("reason") != "VISUAL_TEXT_UNREADABLE" and not pages:
        return ""
    subject = "PDF " + "·".join(map(str, pages)) + "쪽에서" if pdf and pages else "화면에서"
    return (
        subject
        + " 글자를 충분히 읽지 못해 검토가 필요합니다. 원본이나 더 선명한 사본으로 확인해 주세요."
    )


def hwp_inspection_checks(details):
    """Describe extracted text and image coverage using counts only."""
    if details.get("detected_format") != "hwp":
        return []
    checks = []
    characters = details.get("extracted_characters")
    if type(characters) is int and 0 < characters <= 100_000:
        checks.append(
            {
                "label": "한글 본문",
                "state": "읽음",
                "meaning": f"본문 {characters:,}자를 추출해 검사했습니다.",
            }
        )
    media = details.get("embedded_media")
    fields = ("image_count", "images_inspected", "ocr_complete", "lines", "qr_codes")
    if isinstance(media, dict) and all(
        type(media.get(k)) is int and 0 <= media[k] <= 100_000_000 for k in fields
    ):
        count, inspected, complete, lines, qr = (media[k] for k in fields)
        if 0 < count and complete <= inspected <= count:
            state = "판독 완료" if complete == count else "일부 미완료"
            message = f"삽입 그림 {count}개 중 {inspected}개를 검사해 {complete}개의 문자 인식을 마쳤습니다. 읽은 글자 {lines}줄, QR {qr}개."
            for field, label in (("unreadable_images", "판독 불충분"), ("uninspected_images", "미검사")):
                values = media.get(field)
                if isinstance(values, list):
                    ids = [str(n) for n in values[:4] if type(n) is int and 1 <= n <= count]
                    if ids:
                        message += " " + "·".join(ids) + "번 그림 " + label + "."
            checks.append({"label": "한글 삽입 그림", "state": state, "meaning": message})
    if details.get("mail_links_require_review") is True:
        checks.append(
            {
                "label": "메일 링크",
                "state": "수신처 확인 필요",
                "meaning": "문서 안의 메일 링크를 감지했습니다. 링크를 열거나 메일을 보내지 않았습니다. 작성 기관의 안내와 수신처를 대조해 주세요.",
            }
        )
    return checks


def upload_fingerprint(
    filename, data, policy, *, antivirus_enabled=False, prior_antivirus_detection=False
):
    # The name participates in identity without being persisted in reports/audit.
    payload = {
        "filename": filename,
        "sha256": sha256(data),
        "policy": policy,
        "ruleset": RULESET_VERSION,
        "file_report": FILE_REPORT_VERSION,
        "antivirus_enabled": antivirus_enabled is True,
        "temporary_files_allowed": antivirus_enabled is True,
        "prior_antivirus_detection": prior_antivirus_detection is True,
    }
    return sha256(
        json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    )


def _add_check(checks, label, state, meaning):
    checks.append({"label": label, "state": state, "meaning": meaning})


def _structure_checks(result, kind):
    """Build format, structure and active-content checks in display order."""
    details = result.get("details", {})
    risk = details.get("file_risk", {})
    verdict = result.get("verdict", "ERROR")
    checks = []
    if risk.get("signature_match") is False:
        _add_check(
            checks,
            "형식 시그니처",
            "불일치",
            "파일 확장자와 내부 형식이 다르거나 지원하지 않는 조합이에요.",
        )
    elif kind in {"text", "html"}:
        _add_check(
            checks,
            "형식 시그니처",
            "해당 없음",
            "텍스트에는 고정 매직 넘버가 없어요. UTF-8과 내용을 확인했어요.",
        )
    elif risk.get("signature_checked"):
        _add_check(
            checks,
            "형식 시그니처",
            "형식 확인",
            FORMATS.get(kind, "확인된 헤더")
            + "의 형식 단서를 확인했어요. 이것만으로 안전하다는 뜻은 아니에요.",
        )
    else:
        _add_check(checks, "형식 시그니처", "미확인", "지원 형식의 시그니처를 확인하지 못했어요.")
    structural = result.get("stages", {}).get("A", {}).get("status", "SKIPPED")
    if kind in {"text", "html"} and structural == "SKIPPED":
        _add_check(
            checks,
            "내부 구조·종단",
            "해당 없음",
            "일반 텍스트 검사를 적용해요. 바이너리 종단 검사는 해당하지 않아요.",
        )
    else:
        _add_check(
            checks,
            "내부 구조·종단",
            "확인 완료"
            if structural == "PASS"
            else "이상 발견"
            if structural in {"BLOCKED", "DETECTED"}
            else "미완료",
            "지원 파서로 컨테이너와 내부 경계를 검사했어요."
            if structural == "PASS"
            else "아래 탐지 근거와 지원 범위를 확인해 주세요.",
        )
    findings = result.get("findings", [])
    active = bool(details.get("active_actions")) or any(
        f.get("rule_id") in {"HWP_ACTIVE_CONTENT", "WORD_ACTIVE_CONTENT"}
        or (
            f.get("threat_type") in {"pdf_active_content", "file_risk"}
            and f.get("location", {}).get("kind") != "qr_code"
        )
        for f in findings
    )
    _add_check(
        checks,
        "실행 요소·정적 위험",
        "징후 발견" if active else "범위 내 미탐지" if risk.get("status") == "CLEAR" else "미완료",
        "실행 형식·활성 문서 요소·위험한 명령 조합 등 지원 규칙의 결과예요. 전체 악성코드 분석은 아니에요.",
    )
    if kind == "pdf":
        uri_actions = [
            a
            for a in details.get("active_actions", [])
            if isinstance(a, dict) and a.get("action") == "/URI"
        ]
        if uri_actions:
            state = (
                "정제본에서 제거"
                if verdict == "SANITIZE" and details.get("sanitization_action") == "PDF_OBJECT_REWRITE"
                else "검토 필요"
            )
            _add_check(
                checks,
                "PDF 자동 연결 · URI",
                state,
                f"문서 열기 또는 이벤트에 연결된 URI 동작 {len(uri_actions)}건을 발견했습니다. 주소를 방문하거나 앱을 실행하지 않았습니다.",
            )
    return checks


def _visual_checks(visual, ocr, *, pdf, pixel_findings, qr_findings, qr_destination, unreadable):
    """Keep OCR and QR coverage separate from the document's text layer."""
    checks = []
    complete = True
    if ocr.get("status") == "PASS":
        count = ocr.get("line_count")
        engine = ocr.get("engine") or "로컬 OCR"
        coverage = (
            f"{engine}에서 글자 {count}줄을 읽었습니다."
            if isinstance(count, int)
            else f"{engine}에서 문자 인식을 완료했습니다."
        )
        state = (
            "인식된 글자 검토 필요"
            if pixel_findings
            else "인식된 글자 없음"
            if count == 0
            else "인식된 글자 검사 완료"
        )
        scope = f" PDF {visual.get('pages_checked', 0)}쪽을 검사했습니다." if pdf else ""
        meaning = coverage + scope + " 작거나 흐린 글자는 누락될 수 있습니다."
    else:
        complete = False
        state = (
            "일부만 인식"
            if ocr.get("status") == "PARTIAL"
            else "미완료"
            if ocr.get("status") == "ERROR"
            else "미검사"
        )
        if unreadable:
            state, meaning = "판독 불충분 · 검토 필요", unreadable
        else:
            meaning = _OCR_UNAVAILABLE.get(
                ocr.get("reason"), "이미지 속 글자 검사를 완료하지 못했습니다."
            )
    if visual_page_numbers(visual.get("recovery_pages")):
        meaning += " 대비를 보정한 화면도 추가로 검사했습니다."
    _add_check(checks, "화면 속 글자 · 로컬 OCR", state, meaning)
    count = visual.get("qr_count", 0)
    if qr_destination:
        _add_check(
            checks,
            "QR 코드",
            "QR 목적지 확인 필요",
            f"QR {count}개 중 웹 주소나 앱 동작을 발견했습니다. 목적지를 열거나 실행하지 않았습니다.",
        )
    elif qr_findings:
        _add_check(
            checks,
            "QR 코드",
            "내용 검토 필요",
            "QR에 담긴 텍스트에서 확인할 내용을 발견했습니다. 연결이나 앱 실행은 하지 않았습니다.",
        )
    elif visual.get("status") == "PASS":
        _add_check(
            checks,
            "QR 코드",
            f"{count}개 판독" if count else "범위 내 미탐지",
            "이 PC에서 QR을 판독했습니다. 연결이나 앱 실행은 하지 않았습니다.",
        )
    else:
        complete = False
        _add_check(
            checks,
            "QR 코드",
            "검사 미완료" if visual else "미검사",
            "화면 전체의 QR 판독 여부를 확인할 수 없습니다.",
        )
    return checks, complete


def build_file_report(result):
    details = result.get("details", {})
    risk = details.get("file_risk", {})
    kind = details.get("detected_format")
    if not kind or kind == "unknown":
        kind = risk.get("format_hint", "unknown")
    verdict = result.get("verdict", "ERROR")
    eligible = verdict in {"ALLOW", "SANITIZE"} and result.get("can_sanitize") is True
    checks = _structure_checks(result, kind)
    structural = result.get("stages", {}).get("A", {}).get("status", "SKIPPED")
    findings = result.get("findings", [])
    qr_findings = [f for f in findings if f.get("location", {}).get("kind") == "qr_code"]
    qr_destination = any(f.get("rule_id") == "VISUAL_QR_DESTINATION" for f in qr_findings)
    text_stages = [result.get("stages", {}).get(k, {}).get("status", "SKIPPED") for k in ("B", "C")]
    image = kind in {"png", "jpeg", "webp"}
    visible_document = image or kind == "pdf"
    visual = details.get("visual_review", {})
    ocr = visual or details.get("ocr", {})
    pixel_complete = ocr.get("status") == "PASS"
    pixel_findings = [
        f
        for f in findings
        if f.get("location", {}).get("kind") == "image_pixels"
        and f.get("rule_id") != "VISUAL_TEXT_UNREADABLE"
    ]
    unreadable = unreadable_message(visual, pdf=kind == "pdf")
    if visible_document:
        extracted = any(
            f.get("location", {}).get("kind")
            in {"metadata_text", "extracted_text", "pdf_annotation_text", "decoded_trailing_text"}
            for f in findings
        )
        state = (
            "탐지됨"
            if extracted
            else "범위 내 미탐지"
            if any(v in {"PASS", "DETECTED"} for v in text_stages)
            else "미검사"
        )
        _add_check(
            checks,
            "이미지 메타데이터" if image else "추출 텍스트·메타데이터",
            state,
            "파일에서 읽을 수 있는 메타데이터의 텍스트를 검사합니다."
            if image
            else "PDF 본문, 텍스트 주석과 메타데이터에서 읽은 내용을 검사합니다.",
        )
    else:
        _add_check(
            checks,
            "추출 텍스트·민감정보",
            "미검사"
            if all(v == "SKIPPED" for v in text_stages)
            else "탐지됨"
            if "DETECTED" in text_stages
            else "검사 완료",
            "파일에서 추출할 수 있는 본문과 메타데이터를 검사합니다.",
        )
    checks.extend(hwp_inspection_checks(details))
    if visible_document:
        visual_rows, complete = _visual_checks(
            visual,
            ocr,
            pdf=kind == "pdf",
            pixel_findings=pixel_findings,
            qr_findings=qr_findings,
            qr_destination=qr_destination,
            unreadable=unreadable,
        )
        checks.extend(visual_rows)
        eligible = eligible and complete
    av = details.get("antivirus", {"status": "NOT_RUN"})
    av_labels = {
        "NOT_RUN": "미검사",
        "CLEAN": "백신 범위 내 미탐지",
        "DETECTED": "백신 탐지",
        "UNAVAILABLE": "연결 불가",
        "ERROR": "미완료",
    }
    _add_check(
        checks,
        "로컬 백신",
        av_labels.get(av.get("status"), "미완료"),
        av.get("message")
        or "기본 검사에서는 백신 엔진을 사용하지 않아요. 선택한 경우에만 로컬 ClamAV로 검사해요.",
    )
    headline = {
        "ALLOW": "정적 검사 범위에서 위험 징후를 찾지 못했어요",
        "SANITIZE": "원본에서 확인한 항목을 정제했어요",
        "REVIEW": "확인이 필요한 파일이에요",
        "BLOCK": "이 파일의 전달을 차단했어요",
        "ERROR": "파일 검사를 완료하지 못했어요",
    }[verdict]
    if kind in {"hwp", "hwpx"} and verdict == "SANITIZE":
        headline = "한글 문서에서 추출한 TXT가 정적 재검사를 통과했어요."
    if kind == "hwp" and verdict == "REVIEW" and details.get("mail_links_require_review") is True:
        headline = (
            "메일 링크와 다른 검사 근거를 확인할 때까지 파일 전달을 보류합니다."
            if any(f.get("rule_id") != "HWP_MAIL_LINK_REVIEW" for f in findings)
            else "메일 링크의 수신처 확인을 위해 파일 전달을 보류합니다."
        )
    if kind == "docx" and verdict == "SANITIZE":
        headline = "Word 문서에서 추출한 TXT가 정적 재검사를 통과했어요."
    if visible_document and verdict not in {"BLOCK", "ERROR"}:
        if unreadable:
            headline = unreadable
        elif qr_findings:
            eligible = False
            headline = (
                "QR 목적지를 확인해야 해서 파일 전달을 보류했습니다."
                if qr_destination
                else "QR에서 검토가 필요한 내용을 발견했습니다."
            )
        elif pixel_findings:
            eligible = False
            headline = "화면에서 검토가 필요한 내용을 발견해 파일 전달을 보류했습니다."
        elif not pixel_complete and structural in {"PASS", "DETECTED"}:
            headline = "파일 구조는 검사했지만 화면 속 글자 검사가 끝나지 않아 전달을 보류했습니다."
        elif verdict == "ALLOW" and eligible:
            if image and ocr.get("line_count") == 0 and visual.get("qr_count") == 0:
                headline = "정적 검사 범위에서 이미지 구조를 확인했습니다. 화면에서 인식한 글자와 QR이 없습니다."
            else:
                headline = "정적 검사 범위에서 파일 구조와 인식된 글자를 확인했습니다."
        elif not eligible and verdict == "ALLOW":
            headline = "화면의 QR 검사를 완료하지 못해 파일 전달을 보류했습니다."
    return {
        "headline": headline,
        "verdict": verdict,
        "format_label": FORMATS.get(kind, "지원하지 않는 형식"),
        "signature_hex": SIGNATURES.get(
            risk.get("format_hint") if kind in {"docx", "docm", "doc"} else kind
        ),
        "checks": checks,
        "can_download": eligible and isinstance(result.get("clean_bytes"), bytes),
        "original_file_approved": eligible and verdict == "ALLOW",
        "coverage_note": "형식 시그니처는 파일 종류를 식별하는 바이트예요. 전자서명·발행자 신뢰 검증, 모든 악성코드·취약점 탐지를 뜻하지 않아요.",
        "antivirus_status": av.get("status", "NOT_RUN"),
    }
