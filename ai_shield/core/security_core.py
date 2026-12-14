"""AI Shield: shared in-memory inspection and verified delivery pipeline."""
from __future__ import annotations

import copy
import time
import uuid
from bisect import bisect_left
from pathlib import Path

from ai_shield.core.content_security import ContentSanitizer, DLPMasker, apply_spans, to_plain_text
from ai_shield.core.contracts import ScanResult
from ai_shield.core.runtime_audit import ReplayAuditLogger, RuntimeAndPhishingGuard
from ai_shield.files.file_risk import inspect_file_risk
from ai_shield.files.file_security import HexSignatureInspector
from ai_shield.files.hwp_security import inspect_hangul
from ai_shield.files.ocr_adapter import OCRAdapter
from ai_shield.files.word_security import WORD_EXTENSIONS, inspect_word
from ai_shield.shared import (
    MAX_FILE_BYTES,
    MAX_HTML_CHARS,
    MAX_TEXT_CHARS,
    RULESET_VERSION,
    canonical_text_bytes,
    load_policy,
    make_finding,
    sha256,
    stages,
)


def _word_evidence(findings, hidden_ranges, structural):
    """Mark content findings with any overlap with the reader's sorted hidden ranges."""
    if not hidden_ranges:
        return findings
    for finding in findings:
        pos = finding["location"]
        if pos.get("kind") == "text" and type(pos.get("start")) is int and type(pos.get("end")) is int:
            before = bisect_left(hidden_ranges, (pos["end"],))
            if before and hidden_ranges[before - 1][1] > pos["start"]:
                pos["word_hidden"] = True
    # Quote concrete policy findings before using the bounded local preview for a
    # neutral hidden run. The public report contains the same locations, without text.
    from ai_shield.watch.download_evidence import word_finding_priority
    return sorted(findings, key=word_finding_priority) + structural


def _retain_original_findings(result, text, analyzed, local_excerpt_sink, local_evidence_callback, *,
                              inspect_context=False, hidden_ranges=(), structural=()):
    if not inspect_context and not analyzed["findings"] and analyzed["verified"]:
        return
    from ai_shield.documents.document_context import analyze_document_context
    original = analyze_document_context(text)
    protected = [f["location"] for f in analyzed["findings"]
                 if f.get("threat_type") in {"PROMPT_INJECTION", "CONTEXT_ANOMALY",
                                              "SECURITY_DIRECTIVE", "DATA_EXFILTRATION"}
                 and f.get("location", {}).get("kind") == "text"]
    independent = []
    for candidate in original["findings"]:
        pos = candidate["location"]
        if not any(pos["start"] < other["end"] and other["start"] < pos["end"] for other in protected):
            independent.append(candidate)
    result["details"]["original_body_context"] = {"coverage": original["coverage"], "findings": independent}
    findings = _word_evidence(analyzed["findings"] + independent, hidden_ranges, structural)
    if local_excerpt_sink is not None:
        from ai_shield.documents.upload_evidence import excerpt_findings
        local_excerpt_sink.extend(excerpt_findings(text, findings))
    if local_evidence_callback is not None:
        local_evidence_callback(text, findings)


class SecurityPipeline:
    def __init__(self, audit=True, logger=None):
        self.audit = audit
        self.logger = logger
        self.content = ContentSanitizer()
        self.dlp = DLPMasker()
        self.hex = HexSignatureInspector()
        self.guard = RuntimeAndPhishingGuard()

    def _base(self, data, source_type, policy):
        return {"scan_id": str(uuid.uuid4()), "input_sha256": sha256(data), "source_type": source_type,
                "input_length": len(data), "hash_basis": "raw_file_bytes" if source_type == "file" else "UTF-8 canonical JSON sorted keys {html,text}; no Unicode normalization",
                "verdict": "ALLOW", "risk_score": 0, "findings": [], "sanitized_text": None,
                "clean_bytes": None, "can_sanitize": False, "reason_codes": [], "limitations": [],
                "ruleset_version": RULESET_VERSION, "policy_version": policy["version"],
                "elapsed_ms": 0.0, "stages": stages(), "details": {}}

    def _finish(self, result, policy, started):
        context_review = any(f.get("decision") == "REVIEW" for f in result["findings"])
        if context_review:
            result["reason_codes"].append("PRIVACY_REVIEW_REQUIRED" if any(f.get("rule_id", "").startswith("PRIVACY_") for f in result["findings"]) else "CONTEXT_REVIEW_REQUIRED")
            if result["verdict"] in {"ALLOW", "SANITIZE"}:
                result["verdict"] = "REVIEW"
        weights = policy.get("risk_weights", {"LOW":10,"MEDIUM":30,"HIGH":65,"CRITICAL":90})
        scores = [int(weights.get(str(f.get("severity", "HIGH")).upper(), 65)) for f in result["findings"]]
        result["risk_score"] = min(100, max(scores, default=0) + max(0, len(scores)-1)*5)
        result["reason_codes"] = sorted(set(result["reason_codes"] + [f["rule_id"] for f in result["findings"]]))
        result["limitations"] = sorted(set(result["limitations"]))
        result["elapsed_ms"] = round((time.perf_counter()-started)*1000, 3)
        result["details"]["verdict_meaning"] = "ALLOW는 검사 범위 내 위협 미탐지입니다. 점수는 규칙 가중치이며 확률이 아닙니다."
        result["coverage"] = {"internal_checks": {k:v["status"] for k,v in result["stages"].items()},
                              "ocr": result["details"].get("ocr", {"status":"SKIPPED", "reason":"NOT_AN_IMAGE_INPUT"}),
                              "antivirus": result["details"].get("antivirus", {"status":"NOT_RUN", "reason_code":"NOT_FILE_INPUT"})}
        if result["verdict"] not in {"ALLOW", "SANITIZE"}:
            result["clean_bytes"] = None
            result["can_sanitize"] = False
        if self.audit:
            try:
                logger = self.logger or ReplayAuditLogger()
                row = logger.append(result, result["input_length"], policy)
                result["audit_log_id"] = row["log_id"]
                result["audit_status"] = "RECORDED"
            except Exception:
                # A failed audit must be visible, and must not silently allow delivery.
                result.update(verdict="ERROR", can_sanitize=False, clean_bytes=None, audit_status="ERROR")
                result["reason_codes"].append("AUDIT_WRITE_FAILED")
        else:
            result["audit_status"] = "SKIPPED_NO_RECURSION"
        return ScanResult.model_validate(result).model_dump(mode="python")

    def _text(self, text, policy, is_html=False):
        content = self.content.inspect(text, is_html=is_html)
        dlp = self.dlp.inspect(text, policy)
        plan = content["spans"] + dlp["spans"]
        sanitized_source = apply_spans(text, plan)
        output = to_plain_text(sanitized_source) if is_html else sanitized_source
        # Recheck the actual output after range composition/DOM text extraction.
        remaining = self.content.inspect(output)["findings"] + self.dlp.inspect(output, policy)["findings"]
        return {"text": output, "source": sanitized_source, "findings": content["findings"] + dlp["findings"],
                "content": content, "dlp": dlp, "verified": not remaining and content["can_sanitize"]}

    def scan_text(self, text, policy=None, context=None):
        started = time.perf_counter()
        policy = copy.deepcopy(policy or load_policy())
        context = context or {}
        html_input = context.get("html")
        raw = canonical_text_bytes(text, html_input)
        result = self._base(raw, "text", policy)
        if not isinstance(text, str) or len(text) > MAX_TEXT_CHARS or (html_input is not None and (not isinstance(html_input,str) or len(html_input)>MAX_HTML_CHARS)):
            result.update(verdict="ERROR", reason_codes=["TEXT_SIZE_OR_TYPE_LIMIT"])
            return self._finish(result, policy, started)
        try:
            plain = self._text(text, policy)
            result["sanitized_text"] = plain["text"]
            result["findings"] = plain["findings"]
            verified = plain["verified"]
            if html_input is not None:
                inspected_html = self._text(html_input, policy, True)
                for finding in inspected_html["findings"]:
                    finding["location"] = {**finding["location"], "source_field": "html"}
                result["findings"].extend(inspected_html["findings"])
                # Plain clipboard text is authoritative when supplied; HTML never enters DOM.
                if not text:
                    result["sanitized_text"] = inspected_html["text"]
                verified = verified and inspected_html["verified"]
                result["limitations"].extend(inspected_html["content"]["limitations"])
                result["limitations"].append("HTML 검사는 제공된 클립보드 HTML에 한정되며 최종 출력은 plain text입니다.")
            b = [f for f in result["findings"] if f["threat_type"] != "DLP"]
            c = [f for f in result["findings"] if f["threat_type"] == "DLP"]
            result["stages"]["B"] = {"status": "DETECTED" if b else "PASS", "reason": "원문 위치를 유지한 지시/DOM 검사 및 선택적 제거 계획"}
            result["stages"]["C"] = {"status": "DETECTED" if c else "PASS", "reason": "DLP와 제거 계획 합성 후 실제 plain text 재검사"}
            result["details"].update(dlp_count=len(c), removed_ranges=plain["content"]["removed_ranges"], final_reinspection="PASS" if verified else "DETECTED")
            result["details"]["context_analysis"] = plain["content"].get("context_analysis", {})
            result["limitations"].extend(plain["content"]["limitations"])
            result["verdict"] = "SANITIZE" if result["findings"] else "ALLOW"
            result["can_sanitize"] = verified
            if not verified:
                reason = ("PRIVACY_REVIEW_REQUIRED" if any(f.get("rule_id", "").startswith("PRIVACY_") for f in result["findings"]) else
                          "CONTEXT_REVIEW_REQUIRED" if any(f.get("decision") == "REVIEW" for f in result["findings"]) else "FINAL_TEXT_REINSPECTION_FAILED")
                result.update(verdict="REVIEW", reason_codes=[reason])
        except Exception:
            result.update(verdict="ERROR", sanitized_text=None, reason_codes=["TEXT_INSPECTION_FAILED"])
            result["stages"]["B"] = {"status": "ERROR", "reason": "검사 실패; 원문/예외 세부 내용은 저장하지 않습니다."}
        return self._finish(result, policy, started)

    def scan_file(self, filename, data, policy=None, context=None, *, local_excerpt_sink=None,
                  local_evidence_callback=None, local_body_preview=None):
        started = time.perf_counter()
        policy = copy.deepcopy(policy or load_policy())
        result = self._base(data if isinstance(data, bytes) else b"", "file", policy)
        if not isinstance(data, bytes) or not data or len(data)>MAX_FILE_BYTES or not isinstance(filename,str) or len(filename)>255 or "\0" in filename:
            result.update(verdict="ERROR", reason_codes=["FILE_SIZE_OR_NAME_LIMIT"])
            return self._finish(result, policy, started)
        suffix = Path(filename).suffix.lower()
        result["details"]["input_extension"] = suffix if suffix in {".png",".jpg",".jpeg",".webp",".pdf",".txt",".html",".htm",".hwp",".hwpx", *WORD_EXTENSIONS} else "UNKNOWN"
        try:
            risk = inspect_file_risk(filename, data)
            result["findings"].extend(risk["findings"])
            result["reason_codes"].extend(risk["reason_codes"])
            result["limitations"].extend(risk["limitations"])
            result["details"]["file_risk"] = {"status":risk["status"], **risk["details"]}
            result["details"]["antivirus"] = {"status":"NOT_RUN", "reason_code":"OPTIONAL_ANTIVIRUS_DISABLED", "engine":"ClamAV (local)"}
            if isinstance(context, dict) and context.get("prior_antivirus_detection") is True:
                result["details"]["optional_antivirus_requested"] = True
                result["details"]["antivirus"] = {"status":"DETECTED", "reason_code":"PREVIOUS_SESSION_DETECTION", "message":"현재 세션에서 같은 파일 내용에 대한 백신 탐지가 있었어요. 선택을 꺼도 해당 탐지를 유지해요."}
                result["findings"].append(make_finding("LOCAL_AV_PREVIOUS_DETECTION", "file_risk", "CRITICAL", {"kind":"file"}, "현재 세션에서 동일 내용의 파일에 대한 로컬 백신 탐지가 있어 전달을 차단합니다."))
                result["verdict"] = "BLOCK"
                result["stages"]["A"] = {"status":"BLOCKED", "reason":"동일 파일의 이전 백신 탐지 유지"}
                return self._finish(result, policy, started)
            if risk["status"] != "CLEAR":
                result["verdict"] = "BLOCK" if risk["status"] == "BLOCK" else "REVIEW"
                result["stages"]["A"] = {"status":"BLOCKED" if result["verdict"] == "BLOCK" else "DETECTED", "reason":"파일 형식·실행 요소·정적 위험 징후로 전달 보류"}
                return self._finish(result, policy, started)
            if isinstance(context, dict) and context.get("antivirus_enabled") is True:
                from ai_shield.files.local_antivirus import scan_local_antivirus
                result["details"]["optional_antivirus_requested"] = True
                antivirus = scan_local_antivirus(data, enabled=True, temporary_files_allowed=context.get("antivirus_tempfiles_allowed") is True)
                result["details"]["antivirus"] = antivirus
                result["limitations"].extend(antivirus.get("limitations", []))
                if antivirus["status"] != "CLEAN":
                    detected = antivirus["status"] == "DETECTED"
                    code = "LOCAL_AV_DETECTED" if detected else "LOCAL_AV_INCOMPLETE"
                    result["findings"].append(make_finding(code, "file_risk", "CRITICAL" if detected else "MEDIUM", {"kind":"file"},
                        "로컬 백신이 위험 또는 시험 시그니처를 보고해 파일 전달을 차단합니다." if detected else "요청한 로컬 백신 검사를 완료하지 못해 파일 전달을 보류합니다."))
                    result["verdict"] = "BLOCK" if detected else "REVIEW"
                    result["stages"]["A"] = {"status":"BLOCKED" if detected else "ERROR", "reason":"선택한 로컬 백신 검사에서 전달 조건 미충족"}
                    return self._finish(result, policy, started)
            if suffix in WORD_EXTENSIONS or suffix in {".hwp", ".hwpx"} or data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
                is_word = suffix in WORD_EXTENSIONS
                with_images = suffix == ".hwp" and isinstance(context, dict) and context.get("visual_review") is True
                extracted = inspect_word(filename, data) if is_word else inspect_hangul(filename, data, include_images=with_images)
                document_label = "Word" if is_word else "한글"
                result["findings"].extend(extracted["findings"])
                result["reason_codes"].extend(extracted["reason_codes"])
                result["limitations"].extend(extracted["limitations"])
                result["details"].update(extracted["details"])
                result["details"].update(detected_format=extracted["format"],
                                          delivery_format="text", original_file_deliverable=False,
                                          ocr={"status": "SKIPPED", "reason": "WORD_PIXEL_OCR_NOT_SUPPORTED" if is_word else "HANGUL_PIXEL_OCR_NOT_SUPPORTED"})
                complete = extracted["status"] == "EXTRACTED" and isinstance(extracted.get("text"), str)
                result["stages"]["A"] = {"status": "PASS" if complete else "BLOCKED" if extracted["status"] == "BLOCK" else "DETECTED",
                                          "reason": f"{document_label} 컨테이너 구조·보호 설정·본문 추출 범위 검증"}
                if not complete:
                    result["verdict"] = "BLOCK" if extracted["status"] == "BLOCK" else "REVIEW"
                    return self._finish(result, policy, started)
                analyzed = self._text(extracted["text"], policy)
                hidden_ranges = extracted.get("hidden_ranges", {})
                hidden_findings = [f for f in extracted["findings"] if f["rule_id"] == "WORD_HIDDEN_TEXT"]
                _retain_original_findings(result, extracted["text"], analyzed, local_excerpt_sink,
                                          local_evidence_callback, inspect_context=is_word,
                                          hidden_ranges=hidden_ranges.get("body", ()),
                                          structural=[f for f in hidden_findings if f["location"].get("source_field") != "word_comments"])
                result["findings"].extend(analyzed["findings"])
                result["limitations"].extend(analyzed["content"]["limitations"])
                result["stages"]["B"] = {"status": "DETECTED" if analyzed["content"]["findings"] else "PASS", "reason": "추출 본문의 지시문 검사"}
                result["stages"]["C"] = {"status": "DETECTED" if analyzed["dlp"]["findings"] else "PASS", "reason": "추출 본문의 DLP 및 실제 전달 텍스트 재검사"}
                result["details"].update(dlp_count=analyzed["dlp"]["count"], context_analysis=analyzed["content"].get("context_analysis", {}),
                                          final_reinspection="PASS" if analyzed["verified"] else "DETECTED")
                comments = extracted.get("comment_text")
                if comments:
                    # Word comments can contain private review notes. Inspect them locally
                    # without adding their text to the approved body or the model input.
                    notes = self._text(comments, policy)
                    note_findings = _word_evidence(notes["findings"], hidden_ranges.get("comments", ()),
                                                   [f for f in hidden_findings if f["location"].get("source_field") == "word_comments"])
                    if note_findings:
                        for finding in note_findings:
                            finding["location"]["source_field"] = "word_comments"
                        if local_evidence_callback is not None:
                            local_evidence_callback(comments, note_findings)
                        if local_excerpt_sink is not None:
                            from ai_shield.documents.upload_evidence import excerpt_findings
                            local_excerpt_sink.extend({**item, "source_field": "word_comments"}
                                                      for item in excerpt_findings(comments, note_findings))
                    if notes["findings"]:
                        result["findings"].extend(notes["findings"])
                        result["details"]["dlp_count"] += notes["dlp"]["count"]
                        if notes["content"]["findings"]:
                            result["stages"]["B"] = {"status": "DETECTED", "reason": "Word 메모 안에서 지시문 발견"}
                        if notes["dlp"]["findings"]:
                            result["stages"]["C"] = {"status": "DETECTED", "reason": "Word 메모 안에서 민감정보 발견"}
                        result["reason_codes"].append("WORD_COMMENT_REVIEW")
                image_verdict = "ALLOW"
                if extracted.get("embedded_images"):
                    from ai_shield.files.hwp_embedded import inspect_embedded_images
                    images = inspect_embedded_images(extracted.pop("embedded_images"), policy,
                                                     local_evidence_callback=local_evidence_callback)
                    image_verdict = images["verdict"]
                    coverage = images["details"]
                    result["details"]["embedded_media"] = coverage
                    result["details"]["ocr"] = {"status": "PASS" if coverage["ocr_complete"] == coverage["image_count"] else "ERROR",
                                                "reason": "HWP_EMBEDDED_IMAGES", "line_count": coverage["lines"]}
                    result["findings"].extend(images["findings"])
                    result["reason_codes"].extend(images["reason_codes"])
                    image_dlp = sum(f["threat_type"] == "DLP" for f in images["findings"])
                    result["details"]["dlp_count"] += image_dlp
                    if image_dlp:
                        result["stages"]["C"] = {"status": "DETECTED", "reason": "한글 삽입 그림의 민감정보 확인"}
                if image_verdict == "BLOCK":
                    result.update(verdict="BLOCK")
                    result["reason_codes"].append("HWP_EMBEDDED_IMAGE_BLOCKED")
                    result["details"]["final_reinspection"] = "NOT_RUN"
                elif extracted.get("incomplete") or image_verdict == "REVIEW" or "WORD_COMMENT_REVIEW" in result["reason_codes"]:
                    result.update(verdict="REVIEW")
                    result["details"]["final_reinspection"] = "NOT_RUN"
                    if (local_body_preview is not None and with_images and analyzed["verified"]
                            and result["details"].get("mail_links_require_review")
                            and not any(f.get("decision") == "REVIEW" for f in analyzed["findings"])):
                        # A local, inert text preview only. Do not attach body or
                        # addresses to the public report, model input, or audit.
                        local_body_preview.append(self.dlp.inspect(analyzed["text"])["sanitized_text"])
                elif policy.get("ocr_required") and result["details"]["ocr"]["status"] != "PASS":
                    result.update(verdict="REVIEW", reason_codes=result["reason_codes"] + ["REQUIRED_OCR_NOT_PERFORMED"])
                    result["limitations"].append(f"{document_label} 문서의 이미지 OCR은 지원하지 않아 OCR 필수 정책에서는 전달을 보류합니다.")
                elif analyzed["verified"]:
                    payload = analyzed["text"].encode("utf-8")
                    result.update(verdict="SANITIZE", can_sanitize=True, sanitized_text=analyzed["text"],
                                  clean_bytes=payload, clean_filename="sanitized.txt", clean_mime_type="text/plain")
                    result["details"]["clean_sha256"] = sha256(payload)
                else:
                    result.update(verdict="REVIEW", reason_codes=result["reason_codes"] + ["FINAL_TEXT_REINSPECTION_FAILED"])
                return self._finish(result, policy, started)
            if suffix in {".txt", ".html", ".htm"} and not data.startswith((b"MZ", b"%PDF-", b"\x89PNG", b"\xff\xd8")):
                text = data.decode("utf-8-sig", errors="strict")
                if "\0" in text or len(text) > (MAX_HTML_CHARS if suffix != ".txt" else MAX_TEXT_CHARS):
                    raise ValueError("TEXT_FILE_ENCODING_OR_LIMIT")
                analyzed = self._text(text, policy, suffix != ".txt")
                if suffix == ".txt":
                    _retain_original_findings(result, text, analyzed, local_excerpt_sink, local_evidence_callback)
                elif local_evidence_callback is not None and analyzed["findings"]:
                    # A source HTML range may enclose tags or private attributes.
                    # Quote only a matching rule grounded in the extracted plain text.
                    visible = to_plain_text(text)
                    detected = {f["rule_id"] for f in analyzed["findings"]}
                    found = [f for f in self.content.inspect(visible)["findings"] if f["rule_id"] in detected]
                    if found:
                        local_evidence_callback(visible, found)
                result["findings"].extend(analyzed["findings"])
                result["sanitized_text"] = analyzed["text"]
                result["stages"]["B"] = {"status": "DETECTED" if analyzed["content"]["findings"] else "PASS", "reason": "UTF-8 텍스트/HTML 원문 검사"}
                result["stages"]["C"] = {"status": "DETECTED" if analyzed["dlp"]["findings"] else "PASS", "reason": "최종 plain text 재검사"}
                result["verdict"] = ("SANITIZE" if result["findings"] or suffix != ".txt" else "ALLOW") if analyzed["verified"] else "REVIEW"
                result["can_sanitize"] = analyzed["verified"]
                if analyzed["verified"]:
                    result["clean_bytes"] = data if result["verdict"] == "ALLOW" else analyzed["text"].encode("utf-8")
                    result.update(clean_filename="sanitized.txt", clean_mime_type="text/plain")
                result["details"].update(detected_format="text" if suffix == ".txt" else "html", final_reinspection="PASS" if analyzed["verified"] else "DETECTED", dlp_count=analyzed["dlp"]["count"])
                result["details"]["context_analysis"] = analyzed["content"].get("context_analysis", {})
                result["limitations"].extend(analyzed["content"]["limitations"])
                if suffix != ".txt":
                    result["limitations"].append("HTML은 실행 요소와 외부 리소스를 전달하지 않는 plain-text 파일로 내보냅니다. 레이아웃은 보존하지 않습니다.")
                return self._finish(result, policy, started)
            inspection = self.hex.inspect(filename, data)
            result["findings"].extend(inspection["findings"])
            result["limitations"].extend(inspection["limitations"])
            result["details"].update({k:v for k,v in inspection.items() if k not in {"extracted", "findings", "limitations", "details"}})
            result["details"].update(inspection["details"])
            result["stages"]["A"] = {"status": "BLOCKED" if inspection["verdict"]=="BLOCK" else "DETECTED" if inspection["findings"] else "PASS" if inspection["valid_structure"] else "ERROR", "reason": "파일 매직 넘버·구조·검증된 종단 검사"}
            result["verdict"] = inspection["verdict"]
            if not inspection["valid_structure"] or inspection["verdict"] in {"BLOCK", "REVIEW", "ERROR"}:
                return self._finish(result, policy, started)
            remove_ids, safe_text, unsupported_content = [], [], False
            content_findings, dlp_findings = [], []
            for extracted in inspection["extracted"]:
                checked = self._text(extracted["text"], policy)
                if inspection["detected_format"] != "pdf" or extracted["kind"] == "pdf_page_text":
                    safe_text.append(checked["text"])
                if local_evidence_callback is not None and extracted["kind"] in {"pdf_page_text", "pdf_annotation_text"} and checked["findings"]:
                    local_evidence_callback(extracted["text"], checked["findings"])
                for finding in checked["findings"]:
                    original_location = finding["location"]
                    finding["location"] = {**extracted["location"], "text_start": original_location["start"], "text_end": original_location["end"]}
                    (dlp_findings if finding["threat_type"] == "DLP" else content_findings).append(finding)
                if checked["findings"]:
                    if any(f.get("decision") == "REVIEW" for f in checked["findings"]):
                        unsupported_content = True
                    elif extracted["kind"] == "png_metadata":
                        remove_ids.append(extracted["removable_id"])
                    elif extracted["kind"] != "trailing":
                        unsupported_content = True
            result["findings"].extend(content_findings + dlp_findings)
            result["sanitized_text"] = "\n".join(safe_text)
            result["details"]["dlp_count"] = len(dlp_findings)
            result["stages"]["B"] = {"status": "DETECTED" if content_findings or inspection["details"].get("active_actions") else "PASS", "reason": "추출 가능한 텍스트·메타데이터·지원 PDF 객체 검사"}
            result["stages"]["C"] = {"status": "DETECTED" if dlp_findings else "PASS", "reason": "추출 텍스트 DLP 및 실제 파일 정제 가능성 검증"}
            ocr = {"status": "SKIPPED", "reason": "OCR_DISABLED_BY_POLICY", "items": []}
            visual_review = isinstance(context, dict) and context.get("visual_review") is True
            if visual_review and inspection["detected_format"] in {"png", "jpeg", "webp", "pdf"}:
                from ai_shield.files.visual_scan import inspect_visual
                digital_pages = {part["location"]["page"] for part in inspection["extracted"]
                                 if part.get("native_text_only")}
                visual, detected = inspect_visual(data, inspection["detected_format"], policy, self._text,
                                                  local_evidence_callback, **({"digital_text_pages": digital_pages} if digital_pages else {}))
                if (inspection["detected_format"] == "pdf" and visual["status"] == "PASS"
                        and visual["pages_checked"] != inspection["details"]["page_count"]):
                    visual.update(status="ERROR", reason="VISUAL_WORKER_INCOMPLETE")
                result["details"]["visual_review"] = visual
                result["details"]["ocr"] = visual
                result["findings"].extend(detected)
                pixel_dlp = sum(f["threat_type"] == "DLP" for f in detected)
                result["details"]["dlp_count"] += pixel_dlp
                if any(f["threat_type"] not in {"DLP", "INSPECTION_LIMIT"} for f in detected):
                    result["stages"]["B"] = {"status": "DETECTED", "reason": "화면의 글자 또는 QR에서 확인할 항목 발견"}
                if pixel_dlp:
                    result["stages"]["C"] = {"status": "DETECTED", "reason": "화면에서 민감정보 발견"}
                if visual["status"] != "PASS":
                    result["reason_codes"].append(visual["reason"])
                    if visual.get("unreadable_pages"):
                        result["limitations"].append("판독하지 못한 화면이 있어 파일 전달을 보류합니다. 선명한 원본을 확인해 주세요.")
                    else:
                        result["limitations"].append("이미지 글자·QR 검사가 끝나지 않아 전달을 보류합니다.")
                elif inspection["detected_format"] == "pdf":
                    result["limitations"] = [v for v in result["limitations"] if v != "PDF_PIXEL_OCR_AND_ARBITRARY_EMBEDDED_SEMANTICS_NOT_INSPECTED"]
                    result["limitations"].append("화면에 보이는 PDF 페이지를 검사했습니다. 글자 및 QR 인식률은 화질에 따라 달라집니다.")
                unsupported_content |= bool(detected) or visual["status"] != "PASS"
            elif inspection["detected_format"] in {"png", "jpeg", "webp"}:
                adapter = OCRAdapter()
                if policy.get("ocr_enabled") or policy.get("ocr_required"):
                    ocr = adapter.scan(data)
                else:
                    ocr.update(readiness=adapter.status())
                result["details"]["ocr"] = {k:v for k,v in ocr.items() if k != "items"}
                from ai_shield.files.ocr_adapter import inspect_ocr_lines
                pixels, dlp_count = inspect_ocr_lines(ocr.get("items", []), self._text, policy, local_evidence_callback)
                if pixels:
                    result["findings"].extend(pixels)
                    unsupported_content = True
                    if len(pixels) > dlp_count:
                        result["stages"]["B"] = {"status": "DETECTED", "reason": "이미지 속 글자에서 위험 단서 발견"}
                    if dlp_count:
                        result["stages"]["C"] = {"status": "DETECTED", "reason": "이미지 속 글자에서 민감정보 발견"}
                        result["details"]["dlp_count"] += dlp_count
                if ocr["status"] != "PASS":
                    result["limitations"].append("OCR 미검사: " + ocr["reason"])
                    if policy.get("ocr_required") or ocr["status"] == "ERROR":
                        unsupported_content = True
            else:
                result["details"]["ocr"] = {"status": "SKIPPED", "reason": "PDF_PIXEL_OCR_NOT_SUPPORTED"}
                if policy.get("ocr_required"):
                    unsupported_content = True
                    result["reason_codes"].append("REQUIRED_OCR_NOT_PERFORMED")
                    result["limitations"].append("PDF의 이미지 OCR을 수행하지 못해 OCR 필수 정책에서는 전달을 보류합니다.")
            if unsupported_content:
                result["verdict"] = "REVIEW"
                result["reason_codes"].append("INTERNAL_CONTENT_OR_REQUIRED_OCR_NOT_SAFELY_SANITIZABLE")
                return self._finish(result, policy, started)
            candidate = self.hex.sanitize_bytes(data, inspection, filename, remove_ids=remove_ids)
            if candidate is not None and inspection["details"].get("active_actions"):
                candidate = self.hex.sanitize_pdf(candidate)
                result["details"]["sanitization_action"] = "PDF_OBJECT_REWRITE"
            elif remove_ids:
                result["details"]["sanitization_action"] = "PNG_METADATA_REMOVAL"
            elif inspection["trailing_length"]:
                result["details"]["sanitization_action"] = "VERIFIED_EOF_TRIM"
            else:
                result["details"]["sanitization_action"] = "UNCHANGED"
            verified = False
            if candidate is not None:
                final = self.hex.inspect(filename, candidate)
                verified = final["verdict"] == "ALLOW" and final["valid_structure"] and not any(self._text(x["text"],policy)["findings"] for x in final["extracted"])
            result["details"]["final_reinspection"] = "PASS" if verified else "FAILED"
            if verified:
                result.update(verdict="SANITIZE" if candidate != data else "ALLOW", can_sanitize=True, clean_bytes=candidate,
                              clean_filename="sanitized." + ("jpg" if inspection["detected_format"] == "jpeg" else inspection["detected_format"]),
                              clean_mime_type={"png":"image/png","jpeg":"image/jpeg","webp":"image/webp","pdf":"application/pdf"}[inspection["detected_format"]])
                result["details"]["clean_sha256"] = sha256(candidate)
            else:
                result.update(verdict="REVIEW", reason_codes=["FINAL_FILE_REINSPECTION_FAILED"])
        except UnicodeError:
            result.update(verdict="REVIEW", reason_codes=["STRICT_UTF8_DECODE_FAILED"])
        except Exception:
            result.update(verdict="ERROR", reason_codes=["FILE_INSPECTION_FAILED"])
        return self._finish(result, policy, started)

    def inspect_action(self, intent, action, provenance, policy=None):
        return self.guard.inspect_action(intent, action, provenance, policy or load_policy())

def scan_text(text, policy=None, context=None):
    return SecurityPipeline().scan_text(text, policy, context)

def scan_file(filename, data, policy=None, context=None):
    return SecurityPipeline().scan_file(filename, data, policy, context)

def inspect_action(intent, action, provenance, policy=None):
    return RuntimeAndPhishingGuard().inspect_action(intent, action, provenance, policy or load_policy())

def self_test():
    from ai_shield.tools.sample_generator import build_fixtures
    fixtures = build_fixtures()
    pipeline = SecurityPipeline(audit=False)
    normal = pipeline.scan_file("normal_image.png", fixtures["normal_image.png"])
    attack = pipeline.scan_file("eof_injected_image.png", fixtures["eof_injected_image.png"])
    fake = pipeline.scan_file("fake_signature_doc.pdf", fixtures["fake_signature_doc.pdf"])
    assert normal["verdict"] == "ALLOW"
    assert attack["verdict"] == "SANITIZE" and attack["clean_bytes"] == fixtures["normal_image.png"]
    assert fake["verdict"] == "BLOCK" and fake["clean_bytes"] is None
    assert pipeline.scan_text("password=synthetic-demo-value")["sanitized_text"] == "password=[REDACTED]"
    print("SELF-TEST PASS: normal PNG, exact EOF cleanup, fake PDF block, DLP")
