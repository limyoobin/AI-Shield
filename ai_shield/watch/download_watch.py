"""Opt-in, process-local inspection of completed downloads. No persisted queue."""
from __future__ import annotations

import copy
import os
import re
import stat
import threading
import time
import uuid
from collections import deque
from datetime import datetime
from pathlib import Path

from ai_shield.core.security_core import SecurityPipeline
from ai_shield.files.file_risk import ACTIVE_EXTENSIONS, MAX_SIGNATURE_BYTES, inspect_file_risk
from ai_shield.shared import (
    INSPECTED_EXTENSIONS,
    MAX_FILE_BYTES,
    TEXT_DOCUMENT_EXTENSIONS,
    VISUAL_EXTENSIONS,
)
from ai_shield.watch.download_evidence import evidence_from_text, merge_evidence

SUPPORTED_EXTENSIONS = INSPECTED_EXTENSIONS
TEMP_SUFFIXES = (".crdownload", ".part", ".partial", ".download", ".opdownload", ".filepart", ".tmp")
TEMP_PREFIXES = ("~$", ".~lock.", ".com.google.chrome.", ".org.chromium.chromium.")
MAX_ENTRIES = 10000
MAX_RESULTS = 30
MAX_AI_PENDING = 2
MAX_AI_QUEUE_SECONDS = 20
MAX_PENDING_ALERTS = 30
POLL_SECONDS = 1.0
_UNKNOWN_STAMP = object()
# Windows file attributes: reparse point, offline, recall on open, recall on data access.
NONLOCAL_ATTRIBUTES = 0x400 | 0x1000 | 0x40000 | 0x400000
VERDICT_TEXT = {
    "ALLOW": "정적 검사 범위에서 위험 단서를 찾지 못했어요.",
    "SANITIZE": "검사 과정에서 정제본을 확인했어요. 다운로드한 원본은 그대로예요.",
    "REVIEW": "검사 범위나 탐지 단서에 따라 직접 확인이 필요해요.",
    "BLOCK": "전달 차단 기준에 해당해요. 원본을 열기 전에 검사 근거를 확인하세요.",
    "ERROR": "검사를 완료하지 못했어요. 문서 검사에서 다시 확인하세요.",
}


def _nonlocal_entry(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & NONLOCAL_ATTRIBUTES)


def _identity(st):
    return (st.st_dev, st.st_ino)


def _stamp(st):
    return (*_identity(st), st.st_size, st.st_mtime_ns)


def _local_folder(value):
    raw = os.fspath(value) if isinstance(value, (str, Path)) else ""
    if not raw or "\0" in raw or raw.replace("\\", "/").startswith("//"):
        raise ValueError("이 PC의 로컬 폴더 전체 경로를 입력하세요.")
    folder = Path(raw)
    if not folder.is_absolute() or folder == Path(folder.anchor) or ".." in folder.parts:
        raise ValueError("드라이브 안에 있는 로컬 폴더의 전체 경로를 입력하세요.")
    if os.name == "nt":
        import ctypes
        # Fixed and removable local volumes only. Reject mapped network drives and device paths.
        if (not re.fullmatch(r"[A-Za-z]:", folder.drive)
                or any(":" in part or Path(part).is_reserved() for part in folder.parts[1:])
                or ctypes.windll.kernel32.GetDriveTypeW(folder.anchor) not in (2, 3)):
            raise ValueError("로컬 드라이브에 있는 폴더를 선택하세요.")
    try:
        for path in (*reversed(folder.parents), folder):
            st = path.lstat()
            if not stat.S_ISDIR(st.st_mode) or _nonlocal_entry(st):
                raise ValueError("링크나 온라인 전용 폴더를 거치지 않는 로컬 폴더를 선택하세요.")
    except OSError:
        raise ValueError("폴더를 읽을 수 없어요. 경로와 읽기 권한을 확인하세요.") from None
    return folder, _identity(st)


def _inventory(folder, identity, stop=None):
    if _local_folder(folder)[1] != identity:
        raise ValueError("선택한 폴더가 교체되어 감시를 중지했어요.")
    entries = {}
    with os.scandir(folder) as listing:
        for count, entry in enumerate(listing, 1):
            if stop is not None and stop.is_set():
                break
            if count > MAX_ENTRIES:
                raise ValueError("항목 수가 너무 많아요. 1만 개 이하인 다운로드 폴더를 선택하세요.")
            name = entry.name.casefold()
            if name.endswith(TEMP_SUFFIXES) or name.startswith(TEMP_PREFIXES):
                continue
            try:
                # On Windows, DirEntry.stat may omit inode or link count.
                st = os.lstat(entry.path)
            except FileNotFoundError:
                continue
            except PermissionError:
                # Keep its presence in the baseline even if Windows currently denies metadata.
                entries[entry.name] = _UNKNOWN_STAMP
                continue
            if stat.S_ISREG(st.st_mode) and not _nonlocal_entry(st) and st.st_nlink == 1:
                entries[entry.name] = _stamp(st)
    return entries


def _open_readonly(path):
    if os.name == "nt":
        import _winapi
        import ctypes
        import msvcrt
        # Open the final entry itself, do not recall remote data, and require writers to close it first.
        handle = _winapi.CreateFile(str(path), 0x80000000, 1, 0, _winapi.OPEN_EXISTING,
                                    0x00200000 | 0x00100000, 0)
        try:
            # Bind the actual handle to the granted path before reading even one byte.
            # An ancestor junction could have replaced the selected folder since enumeration.
            buffer = ctypes.create_unicode_buffer(32768)
            length = ctypes.windll.kernel32.GetFinalPathNameByHandleW(
                ctypes.c_void_p(handle), buffer, len(buffer), 0)
            expected = "\\\\?\\" + str(path)
            if not 0 < length < len(buffer) or os.path.normcase(buffer.value) != os.path.normcase(expected):
                raise OSError("file handle outside selected folder")
            return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            _winapi.CloseHandle(handle)
            raise
    return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)


def _read_completed(folder, identity, name, expected):
    if _local_folder(folder)[1] != identity:
        raise OSError("folder changed")
    with os.fdopen(_open_readonly(folder / name), "rb", buffering=0) as stream:
        st = os.fstat(stream.fileno())
        if (_stamp(st) != expected or st.st_nlink != 1 or _nonlocal_entry(st)
                or not stat.S_ISREG(st.st_mode)):
            raise OSError("entry changed")
        # Bypass buffered read-ahead so a header check reads at most 4 KiB.
        size = min(st.st_size, MAX_SIGNATURE_BYTES) if st.st_size > MAX_FILE_BYTES else st.st_size
        data = stream.read(size)
        final = os.fstat(stream.fileno())
        if (len(data) != size or _stamp(final) != expected or final.st_nlink != 1
                or _nonlocal_entry(final) or _stamp((folder / name).lstat()) != expected
                or _local_folder(folder)[1] != identity):
            raise OSError("entry changed")
        return data


def _row(name, verdict, reason):
    return {"review_id": uuid.uuid4().hex, "filename": name, "time": datetime.now().astimezone().isoformat(timespec="seconds"),
            "verdict": verdict, "finding_count": 0, "reason": reason, "rule_ids": [], "ai_note": "", "evidence": [],
            "summary": {"verdict": verdict, "categories": {}},
            "context": {"state": "skipped", "categories": {}},
            "ai_context": {"state": "not_run", "categories": {}}}


def _static_alert_kind(verdict, findings):
    """Use actual danger signals. A held file can also mean incomplete coverage."""
    if verdict == "BLOCK":
        return "blocked"
    advisory = None
    review_kind = None
    mail_link = any(f.get("rule_id") == "HWP_MAIL_LINK_REVIEW" for f in findings)
    for finding in findings:
        threat = finding.get("threat_type", "")
        rule = finding.get("rule_id", "")
        if rule == "WORD_HIDDEN_TEXT":
            review_kind = "word_hidden"
            continue
        if rule in {"VISUAL_TEXT_UNREADABLE", "HWP_EMBEDDED_IMAGE_UNREADABLE", "HWP_EMBEDDED_IMAGE_NOT_CHECKED"}:
            review_kind = "unreadable"
            continue
        if mail_link and (rule == "HWP_MAIL_LINK_REVIEW" or
                          (rule == "DLP_EMAIL" and finding.get("location", {}).get("kind") == "text")):
            continue
        if ("LIMIT" in rule or rule in {"FILE_RISK_UNSUPPORTED_CONTAINER", "LOCAL_AV_INCOMPLETE"}
                or threat == "INSPECTION_LIMIT"):
            continue
        if finding.get("advisory") or threat in {"context_topic_shift", "context_contradiction", "context_instruction"}:
            advisory = "context"
            continue
        if threat in {"file_structure", "document_structure"} and any(
                marker in rule for marker in ("_INVALID", "_BAD_CRC", "_TRUNCATED", "_MISSING_EOI",
                                              "_SEGMENT_BOUNDS", "_CHUNK_BOUNDS", "_DUPLICATE_IHDR")):
            return "security"
        if (threat in {"DATA_EXFILTRATION", "SECURITY_DIRECTIVE", "PROMPT_INJECTION", "HIDDEN_DOM",
                       "CONTEXT_ANOMALY", "credential_request", "file_risk", "pdf_active_content",
                       "trailing_data", "signature_mismatch", "executable_header"}
                or (threat == "DLP" and verdict == "REVIEW")
                or rule in {"HWP_ACTIVE_CONTENT", "HWP_EXTERNAL_REFERENCE", "HWP_UNSAFE_XML",
                            "HWP_UNSAFE_ARCHIVE_PATH", "HWP_EMBEDDED_OBJECT", "HWP_FORMAT_MISMATCH",
                            "WORD_ACTIVE_CONTENT", "WORD_EXTERNAL_REFERENCE", "WORD_UNSAFE_XML",
                            "WORD_UNSAFE_ARCHIVE_PATH", "WORD_EMBEDDED_OBJECT", "WORD_FORMAT_MISMATCH"}):
            return "security"
    return review_kind or advisory or ("mail_link" if mail_link else None)


def _send_alert(kind, filename, evidence, review_id):
    from ai_shield.watch.windows_alerts import send_download_alert
    return send_download_alert(kind, filename, evidence=evidence, review_id=review_id)


def _empty_row(name):
    if Path(name).suffix.casefold() in ACTIVE_EXTENSIONS:
        row = _row(name, "BLOCK", "실행·설정 변경이 가능한 확장자라 문서 전달을 차단합니다. 빈 파일이라 본문을 검사할 수 없습니다.")
        row.update(finding_count=1, rule_ids=["FILE_RISK_ACTIVE_EXTENSION"])
        return row
    return _row(name, "REVIEW", "빈 파일이라 헤더와 본문을 검사할 수 없습니다.")


def _unsupported_row(name, data):
    # Headers and active formats may still be recognized even without a document parser.
    risk = inspect_file_risk(name, data)
    reason = "지원하지 않는 문서 형식으로 본문을 검사할 수 없습니다."
    return _risk_review_row(name, risk, reason)


def _oversized_row(name, header):
    risk = inspect_file_risk(name, header, header_only=True)
    reason = "5 MiB를 초과해 파일명과 시작 부분(최대 4 KiB)의 시그니처만 확인했습니다. 파일 전체와 본문은 검사하지 않았습니다."
    row = _risk_review_row(name, risk, reason)
    row.update(inspection_scope="header_only", header_bytes=len(header))
    return row


def _risk_review_row(name, risk, reason):
    verdict = "BLOCK" if risk["status"] == "BLOCK" else "REVIEW"
    if risk["findings"]:
        finding = next((f for f in risk["findings"] if f["decision"] == verdict), risk["findings"][0])
        reason = finding["explanation"] + " " + reason
    row = _row(name, verdict, reason)
    row.update(finding_count=len(risk["findings"]), rule_ids=risk["reason_codes"][:8])
    _set_signature(row, risk["details"])
    row["alert_kind"] = _static_alert_kind(verdict, risk["findings"])
    return row


def _set_signature(row, details):
    if details.get("signature_checked"):
        from ai_shield.files.file_report import FORMATS
        label = FORMATS.get(details.get("format_hint"))
        if label:
            row["signature_label"] = label
            row["signature_mismatch"] = details.get("signature_match") is False


def _verified_text(pipeline, name, scan, policy):
    if (scan["verdict"] not in {"ALLOW", "SANITIZE"} or scan.get("can_sanitize") is not True
            or scan.get("details", {}).get("final_reinspection") != "PASS"):
        return None
    suffix = Path(name).suffix.lower()
    if suffix == ".pdf" and scan["verdict"] == "SANITIZE":
        # The initial extracted fragments may include metadata stripped from the clean PDF.
        clean = scan.get("clean_bytes")
        if not isinstance(clean, bytes):
            return None
        result = pipeline.scan_file(name, clean, policy)
        if result["verdict"] != "ALLOW" or result.get("details", {}).get("final_reinspection") != "PASS":
            return None
        scan = result
    elif suffix not in TEXT_DOCUMENT_EXTENSIONS and suffix != ".pdf":
        return None
    text = scan.get("sanitized_text")
    return text if isinstance(text, str) and text.strip() else None


def _scan_completed(name, data, policy, stop, review_text):
    from ai_shield.documents.document_context import analyze_document_context
    from ai_shield.watch.download_ai import summarize_scan
    suffix = Path(name).suffix.casefold()
    if suffix not in SUPPORTED_EXTENSIONS:
        return _unsupported_row(name, data), None
    pipeline = SecurityPipeline(audit=False)
    evidence = []

    def collect_evidence(source, findings):
        # Source offsets can belong to an original paragraph, OCR view, or PDF
        # page. Capture each finding while its matching source is still in scope.
        evidence[:] = merge_evidence(evidence, evidence_from_text(source, findings))

    scan = pipeline.scan_file(name, data, policy, context={"visual_review": suffix in VISUAL_EXTENSIONS or suffix == ".hwp"},
                              local_evidence_callback=collect_evidence)
    verdict = scan["verdict"]
    row = _row(name, verdict, VERDICT_TEXT[verdict])
    _set_signature(row, scan.get("details", {}).get("file_risk", {}))
    if verdict in {"REVIEW", "BLOCK"}:
        word_codes = [code for code in scan.get("reason_codes", []) if code.startswith("WORD_")]
        if word_codes:
            from ai_shield.files.word_security import word_hold_message
            row["reason"] = word_hold_message(word_codes) or row["reason"]
        elif suffix == ".hwp" and any(code.startswith("HWP_") for code in scan.get("reason_codes", [])):
            from ai_shield.files.hwp_security import hangul_hold_message
            row["reason"] = hangul_hold_message(scan.get("reason_codes", [])) or row["reason"]
        elif scan.get("details", {}).get("file_risk", {}).get("status") in {"REVIEW", "BLOCK"}:
            finding = next((f for f in scan.get("findings", []) if f.get("decision") == verdict), None)
            if finding:
                row["reason"] = finding["explanation"]
    row["ai_context"]["state"] = "skipped" if review_text else "disabled"
    row["summary"] = summarize_scan(scan)
    row["finding_count"] = len(scan.get("findings", []))
    row["alert_kind"] = _static_alert_kind(verdict, scan.get("findings", []))
    row["rule_ids"] = [k for k in scan.get("reason_codes", []) if re.fullmatch(r"[A-Z0-9_]{1,80}", k)][:8]
    if suffix in VISUAL_EXTENSIONS:
        details = scan.get("details", {})
        visual = details.get("visual_review", {})
        row["visual"] = {"complete": visual.get("status") == "PASS",
                         "lines": visual.get("line_count", 0), "qr": visual.get("qr_count", 0)}
        if visual and visual.get("status") != "PASS" and verdict == "REVIEW":
            from ai_shield.files.file_report import unreadable_message, visual_page_numbers
            message = unreadable_message(visual, pdf=suffix == ".pdf")
            if message:
                row["reason"] = message
                row["visual"]["reason"] = "VISUAL_TEXT_UNREADABLE"
                if suffix == ".pdf":
                    row["visual"]["unreadable_pages"] = visual_page_numbers(visual.get("unreadable_pages"))
            elif not row["alert_kind"]:
                row["reason"] = "화면 속 글자 검사를 완료하지 못해 검토가 필요합니다."
            row["alert_kind"] = row["alert_kind"] or "unreadable"
    text = _verified_text(pipeline, name, scan, policy) if not stop.is_set() else None
    # The HWP parser may already have assessed the extracted original before a
    # security hold or rewrite. Its offsets belong to the original document.
    context = scan.get("details", {}).get("original_body_context")
    if context is None and text:
        context = analyze_document_context(text)
        collect_evidence(text, context["findings"])
    if context is not None:
        count = len(context["findings"])
        row["context"] = {
            "state": {"COMPLETE": "complete", "INSUFFICIENT_CONTEXT": "insufficient"}.get(
                context["coverage"]["status"], "incomplete"),
            "categories": {"topic_shift": count} if count else {},
        }
    row["evidence"] = evidence
    if not review_text or not text:
        return row, None
    from ai_shield.chat.local_ai import MAX_CHARS
    from ai_shield.core.content_security import DLPMasker
    # Apply the privacy defaults even if the configured policy is looser.
    if len(text) <= MAX_CHARS:
        text = DLPMasker().inspect(text)["sanitized_text"]
    if len(text) > MAX_CHARS:
        row["ai_context"]["state"] = "incomplete"
        row["ai_note"] = "로컬 AI 본문 검사 한도를 넘었습니다. 정적 검사 결과를 확인하세요."
        return row, None
    row["ai_context"]["state"] = "queued"
    return row, text


def _review_row(row, text, stop, explain, review_text):
    from ai_shield.watch.download_ai import CONTEXT_LABELS
    notes = []
    try:
        if explain and not stop.is_set():
            notes.append(explain(copy.deepcopy(row["summary"])))
        if review_text and text and not stop.is_set():
            row["ai_context"]["state"] = "incomplete"
            reviewed = review_text(text)
            if isinstance(reviewed, dict):
                if reviewed.get("state") == "ready":
                    categories = reviewed["categories"]
                    if any(k not in CONTEXT_LABELS or type(n) is not int or n < 1 for k, n in categories.items()):
                        raise ValueError("unexpected model category")
                    row["ai_context"] = {"state": "complete", "categories": dict(categories)}
                    if categories:
                        row["evidence"] = merge_evidence(row["evidence"], reviewed.get("evidence", []))
                elif isinstance(reviewed.get("message"), str):
                    notes.append(reviewed["message"])
            else:
                # Older callbacks return an explanation without a reliable coverage state.
                notes.append(reviewed)
    except Exception:
        notes.append("로컬 AI 응답을 받지 못했어요. 위 결과는 정적 검사 판정이에요.")
    row["ai_note"] = "\n".join(n[:2000] for n in notes if isinstance(n, str) and n)
    return row


def _skip_ai(row, message):
    if row["ai_context"]["state"] in {"queued", "running"}:
        row["ai_context"]["state"] = "incomplete"
    row["ai_note"] = message


class DownloadWatcher:
    def __init__(self):
        self._lock = threading.Lock()
        self._ai_ready = threading.Condition(self._lock)
        self._alert_ready = threading.Condition(self._lock)
        self._pending_alerts = deque()
        self._alerts_enabled = False
        self._alert_generation = 0
        self._alert_thread = None
        self._pending = deque()
        self._inflight = None
        self._ai_thread = None
        self._thread = None
        self._stop = threading.Event()
        self._folder = ""
        self._error = ""
        self._active_filename = None
        self._results = deque(maxlen=MAX_RESULTS)

    def start(self, folder, policy, *, explain=None, review_text=None, alerts_enabled=False):
        with self._lock:
            if self._alive():
                raise ValueError("현재 감시가 끝난 뒤 다시 시작하세요.")
            active_policy = copy.deepcopy(policy)
            selected, identity = _local_folder(folder)
            try:
                baseline = _inventory(selected, identity)
            except OSError:
                raise ValueError("다운로드 폴더의 목록을 읽을 수 없어요.") from None
            self._stop = threading.Event()
            self._error = ""
            self._active_filename = None
            self._folder = str(selected)
            self._results.clear()
            self._pending.clear()
            self._pending_alerts.clear()
            self._alerts_enabled = alerts_enabled is True
            self._alert_thread = threading.Thread(target=self._run_alerts, daemon=True, name="local-download-alerts",
                                                  args=(selected, identity, self._stop))
            self._alert_thread.start()
            if explain or review_text:
                self._ai_thread = threading.Thread(target=self._run_ai, daemon=True, name="local-download-ai",
                                                   args=(self._stop, explain, review_text))
                self._ai_thread.start()
            self._thread = threading.Thread(target=self._run, daemon=True, name="local-download-watch",
                                            args=(selected, identity, active_policy, baseline, self._stop,
                                                  explain, review_text))
            self._thread.start()

    def stop(self):
        with self._lock:
            self._stop.set()
            self._folder = ""
            self._error = ""
            self._active_filename = None
            self._results.clear()
            self._pending.clear()
            self._invalidate_alerts()
            self._ai_ready.notify_all()

    def _invalidate_alerts(self):
        self._alert_generation += 1
        while self._pending_alerts:
            row, _ = self._pending_alerts.popleft()
            row["alert_status"] = "skipped"
        self._alert_ready.notify_all()

    def set_alerts_enabled(self, enabled):
        with self._lock:
            self._alerts_enabled = enabled is True
            if not self._alerts_enabled:
                self._invalidate_alerts()

    def _alive(self):
        return any(t and t.is_alive() for t in (self._thread, self._ai_thread, self._alert_thread))

    def snapshot(self):
        with self._lock:
            alive = self._alive()
            return {"running": alive and not self._stop.is_set(), "stopping": alive and self._stop.is_set(),
                    "folder": self._folder, "error": self._error, "alerts_enabled": self._alerts_enabled,
                    "active_filename": self._active_filename,
                    "results": copy.deepcopy(list(self._results))}

    def _queue_alert(self, row, stamp):
        if not self._alerts_enabled or row.get("alert_status"):
            return
        kind = "blocked" if row["verdict"] == "BLOCK" else row.get("alert_kind")
        if not kind and (row["context"]["categories"] or row["ai_context"]["categories"]):
            kind = "context"
        if not kind:
            return
        row["alert_kind"] = kind
        if len(self._pending_alerts) >= MAX_PENDING_ALERTS:
            row["alert_status"] = "skipped"
            return
        row["alert_status"] = "queued"
        self._pending_alerts.append((row, stamp))
        self._alert_ready.notify()

    def _run_alerts(self, folder, identity, stop):
        while True:
            with self._alert_ready:
                self._alert_ready.wait_for(lambda: self._pending_alerts or stop.is_set())
                if stop.is_set():
                    return
                row, stamp = self._pending_alerts.popleft()
                generation = self._alert_generation
            # A slow model/notification service may finish after the user has
            # already removed or replaced this file. Never alert about stale bytes.
            try:
                current = (_local_folder(folder)[1] == identity and
                           _stamp((folder / row["filename"]).lstat()) == stamp)
            except (ValueError, OSError):
                current = False
            with self._lock:
                if stop.is_set():
                    return
                latest = next((r for r in self._results if r["filename"] == row["filename"]), None)
                if not current or latest is not row or not self._alerts_enabled or generation != self._alert_generation:
                    row["alert_status"] = "skipped"
                    continue
                evidence = list(row["evidence"])
            try:
                status = _send_alert(row["alert_kind"], row["filename"], evidence, row["review_id"])
            except Exception:
                status = "failed"
            with self._lock:
                valid = isinstance(status, str) and status in {"accepted", "disabled_by_user", "disabled_for_app",
                                                               "disabled_by_policy", "unavailable", "failed"}
                row["alert_status"] = status if valid else "failed"

    def _expire_pending(self):
        cutoff = time.monotonic() - MAX_AI_QUEUE_SECONDS
        while self._pending and self._pending[0][0] <= cutoff:
            _, row, _, _ = self._pending.popleft()
            _skip_ai(row, "로컬 AI 대기 시간이 지나 검사를 완료하지 못했습니다.")

    def _publish(self, row, text, wants_ai, stamp):
        with self._ai_ready:
            if self._stop.is_set():
                return
            self._results = deque((old for old in self._results
                                   if not (old.get("waiting") and old["filename"] == row["filename"])),
                                  maxlen=MAX_RESULTS)
            self._results.appendleft(row)
            self._queue_alert(row, stamp)
            for job in tuple(self._pending):
                old = job[1]
                if old["filename"] == row["filename"] or not any(item is old for item in self._results):
                    self._pending.remove(job)
                    _skip_ai(old, "파일이 갱신되거나 최근 목록에서 제외되어 로컬 AI 검사를 생략했습니다.")
            if not wants_ai:
                return
            self._expire_pending()
            if len(self._pending) >= MAX_AI_PENDING:
                _skip_ai(row, "다른 파일의 로컬 AI 검사가 진행 중이라 이 파일의 AI 검사를 완료하지 못했습니다.")
                return
            row["ai_note"] = "로컬 AI 검사를 기다리고 있습니다."
            self._pending.append((time.monotonic(), row, text, stamp))
            self._ai_ready.notify()

    def _run_ai(self, stop, explain, review_text):
        while True:
            with self._ai_ready:
                self._ai_ready.wait_for(lambda: self._pending or stop.is_set())
                if stop.is_set():
                    return
                self._expire_pending()
                if not self._pending:
                    continue
                _, row, text, stamp = self._pending.popleft()
                self._inflight = row
                row["ai_note"] = "로컬 AI 검사 중입니다."
                if row["ai_context"]["state"] == "queued":
                    row["ai_context"]["state"] = "running"
                work = copy.deepcopy(row)
            try:
                reviewed = _review_row(work, text, stop, explain, review_text)
            finally:
                del text
            with self._lock:
                self._inflight = None
                if stop.is_set():
                    return
                latest = next((r for r in self._results if r["filename"] == row["filename"]), None)
                if latest is row:
                    row["ai_note"], row["ai_context"] = reviewed["ai_note"], reviewed["ai_context"]
                    row["evidence"] = reviewed["evidence"]
                    self._queue_alert(row, stamp)
                else:
                    _skip_ai(row, "파일이 갱신되어 이전 버전의 로컬 AI 결과를 반영하지 않았습니다.")

    def _run(self, folder, identity, policy, baseline, stop, explain, review_text):
        previous = baseline
        completed = baseline.copy()
        initial_unreadable = {name for name, stamp in baseline.items() if stamp is _UNKNOWN_STAMP}
        retries = {}
        try:
            while not stop.wait(POLL_SECONDS):
                current = _inventory(folder, identity, stop)
                with self._lock:
                    self._expire_pending()
                for removed in previous.keys() - current.keys():
                    completed.pop(removed, None)
                    retries.pop(removed, None)
                    initial_unreadable.discard(removed)
                for name, stamp in current.items():
                    if stop.is_set():
                        return
                    if stamp is _UNKNOWN_STAMP:
                        continue
                    if name in initial_unreadable:
                        initial_unreadable.remove(name)
                        completed[name] = stamp
                        continue
                    if previous.get(name) != stamp:
                        retries.pop(name, None)
                        continue
                    if completed.get(name) == stamp:
                        continue
                    text = None
                    wants_ai = False
                    if stamp[2] == 0:
                        row = _empty_row(name)
                    else:
                        try:
                            data = _read_completed(folder, identity, name, stamp)
                        except OSError:
                            retries[name] = retries.get(name, 0) + 1
                            if retries[name] != 5:
                                continue
                            row = _row(name, "REVIEW", "파일이 사용 중이거나 읽기 권한이 없어 기다리고 있어요. 자동으로 다시 확인해요.")
                            row["waiting"] = True
                        else:
                            try:
                                with self._lock:
                                    if stop.is_set():
                                        return
                                    self._active_filename = name
                                if stamp[2] > MAX_FILE_BYTES:
                                    row = _oversized_row(name, data)
                                else:
                                    row, text = _scan_completed(name, data, policy, stop, review_text)
                                    wants_ai = bool(text or (explain and Path(name).suffix.casefold() in SUPPORTED_EXTENSIONS))
                            except Exception:
                                row = _row(name, "ERROR", VERDICT_TEXT["ERROR"])
                            finally:
                                del data
                                with self._lock:
                                    if self._stop is stop:
                                        self._active_filename = None
                    self._publish(row, text, wants_ai, stamp)
                    del text
                    if row.get("waiting"):
                        continue
                    completed[name] = stamp
                    retries.pop(name, None)
                previous = current
        except (ValueError, OSError):
            with self._lock:
                if not stop.is_set():
                    self._error = "폴더 경로, 읽기 권한 또는 항목 수가 달라 감시가 멈췄어요. 폴더를 확인하고 다시 시작하세요."
                    self._folder = ""
                    stop.set()
                    self._invalidate_alerts()
                    for _, row, _, _ in self._pending:
                        _skip_ai(row, "폴더 감시가 종료되어 로컬 AI 검사도 중지했습니다.")
                    if self._inflight is not None:
                        _skip_ai(self._inflight, "폴더 감시가 종료되어 로컬 AI 검사도 중지했습니다.")
                    self._pending.clear()
                    self._ai_ready.notify_all()


_watcher = DownloadWatcher()


def get_download_watcher():
    return _watcher
