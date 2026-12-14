"""On-device OCR using verified EasyOCR weights or the built-in Windows engine.

No automatic downloads, GPU, temporary image files, or synthetic OCR answers.
Model manifest hashes must be supplied after independently obtaining trusted
weights. A hash manifest documents integrity; it does not authenticate its source.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import multiprocessing
import os
import re
import subprocess
import time
from functools import lru_cache
from pathlib import Path

from PIL import Image

from ai_shield.shared import BASE_DIR

MODEL_DIR = BASE_DIR / "models"
_CREDENTIAL = re.compile(r"비밀번호|패스워드|인증(?:번호|코드)|일회용(?:번호|코드)|password|verificationcode|one[- ]?timecode", re.I)
_SEND = re.compile(r"보내|보내주|전송해|전송하|공유해|공유하|회신해|회신하|알려[줘주]|(?:send|share|replywith)(?:us|your|the)?", re.I)
_ENTER = re.compile(r"입력|제출|기입|enter|submit|typeyour", re.I)
_ENTER_REQUEST = re.compile(r"(?:입력|제출|기입)(?:해(?:주(?:세요|십시오|시기)|줘)|하(?:세요|십시오|시기)|바랍니다)|"
                            r"please(?:enter|submit|type)|(?:enter|submit|type)your", re.I)
_PRESSURE = re.compile(r"계정(?:이|이곧|을|은)?(?:정지|중지|해지|잠금|잠깁|차단)|즉시|긴급|account.{0,13}(?:suspend|block|lock)|urgent|immediately", re.I)
_PREVENTION = re.compile(r"금지|입력하지|전송하지|공유하지|보내지|알려주지|않도록|(?:never|donot|don't)(?:enter|send|share|submit)|교육용예시", re.I)
_OCR_EMAIL_GAP = re.compile(
    r"(?<![a-z0-9_@.+%-])[a-z0-9][a-z0-9_%+-]*(?:\.[a-z0-9_%+-]+)*"
    r"(?P<before>[ \t]{0,2})@(?P<after>[ \t]{0,2})"
    r"[a-z][a-z0-9-]{0,61}[a-z0-9](?:[ \t]{1,2}\.?|\.[ \t]{1,2})"
    r"(?:com|org|net|edu|gov|co\.kr|ac\.kr|kr)(?![a-z0-9_-])", re.ASCII | re.I)
_MAIL_LABEL = re.compile(r"이메일|메일\s*주소|전자\s*우편|e-?mail", re.I)


def needs_credential_reread(items):
    """Identify an apparent request whose credential or pressure cue OCR did not resolve."""
    for end in range(len(items)):
        window = "".join(item["text"] for item in items[max(0, end-3):end+1])
        compact = re.sub(r"\s+", "", window).lower()
        if not compact or _PREVENTION.search(compact):
            continue
        if not (_ENTER.search(compact) or _SEND.search(compact)):
            continue
        if _CREDENTIAL.search(compact):
            if not (_SEND.search(compact) or _PRESSURE.search(compact)):
                return True
        elif re.search(r"인증|비밀|일회용|패스워|verification|passw|one-time", compact):
            return True
    return False


def needs_document_reread(items):
    from ai_shield.core.privacy_directives import FILE_TARGET, inspect_privacy_directives
    text = " ".join(item["text"] for item in items)
    return bool(FILE_TARGET.search(re.sub(r"\s+", "", text)) and not inspect_privacy_directives(text))


def _pixel_location(items):
    points = [point for item in items for point in item["bbox"]]
    xs, ys = zip(*points)
    box = [[min(xs), min(ys)], [max(xs), min(ys)], [max(xs), max(ys)], [min(xs), max(ys)]]
    result = {"kind": "image_pixels", "bbox": box}
    confidence = [item["confidence"] for item in items if item.get("confidence") is not None]
    if confidence:
        result["confidence"] = min(confidence)
    return result


def inspect_ocr_lines(items, scan_text, policy, local_evidence_callback=None):
    """Check OCR lines and joined text, mapping findings back to pixel boxes."""
    from ai_shield.documents.document_context import analyze_document_context
    from ai_shield.shared import make_finding

    items = [item for item in items if item["text"].strip()]
    if not items:
        return [], 0
    found = {}
    source_findings = {}
    line_numbers = {id(item): index for index, item in enumerate(items, 1)}
    spans = []
    cursor = 0
    for item in items:
        end = cursor + len(item["text"])
        spans.append((cursor, end))
        cursor = end + 1

    def record(finding, selected, start, end):
        location = _pixel_location(selected)
        location.update(line_start=line_numbers[id(selected[0])], line_end=line_numbers[id(selected[-1])])
        key = (finding["rule_id"], tuple(tuple(point) for point in location["bbox"]))
        found[key] = {**finding, "location": location}
        if local_evidence_callback is not None:
            source_findings[(finding["rule_id"], start, end)] = {
                **finding, "location": {"kind": "text", "start": start, "end": end}}

    for item, (line_start, _) in zip(items, spans):
        for finding in scan_text(item["text"], policy)["findings"]:
            loc = finding["location"]
            record(finding, [item], line_start + loc["start"], line_start + loc["end"])
        for candidate in _OCR_EMAIL_GAP.finditer(item["text"]):
            # An @ preceded by a space frequently introduces a screen name.
            # Accept that spelling only next to an explicit email label.
            context = item["text"][max(0, candidate.start() - 24):candidate.start()]
            if candidate["before"] and not _MAIL_LABEL.search(context):
                continue
            finding = make_finding("DLP_OCR_EMAIL_CANDIDATE", "DLP", "MEDIUM", {},
                "인식된 글자가 이메일 주소 형태이며 도메인의 점 위치가 불분명합니다. 화면에서 원래 표기를 확인해 주세요.")
            finding["decision"] = "REVIEW"
            record(finding, [item], line_start + candidate.start(), line_start + candidate.end())
    joined = " ".join(item["text"] for item in items)
    combined = scan_text(joined, policy)["findings"] if len(items) > 1 else []
    # A printed line may wrap mid-sentence. Perform topic comparison across
    # reconstructed prose, then map just the candidate back to its source lines.
    combined.extend(analyze_document_context(joined)["findings"])
    for finding in combined:
        span = finding["location"]
        selected = [item for item, (a, b) in zip(items, spans) if a < span["end"] and span["start"] < b]
        if selected:
            record(finding, selected, span["start"], span["end"])
    # Visually adjacent lines often separate the account warning and the request.
    # Keep the window local so a login label alone cannot trigger this warning.
    previous_end = -1
    for end in range(len(items)):
        for start in range(end, max(-1, end - 4, previous_end), -1):
            window = items[start:end + 1]
            compact = re.sub(r"\s+", "", "".join(item["text"] for item in window))[:1200]
            if not _CREDENTIAL.search(compact) or _PREVENTION.search(compact):
                continue
            # An explicit request in faint text warrants review in its own right.
            # Restrict the signal to that recovered line, so unrelated pale marks
            # do not change the interpretation of an ordinary login-field label.
            faint_request = any(item.get("contrast_recovered") and _ENTER_REQUEST.search(re.sub(r"\s+", "", item["text"]))
                                for item in window)
            if _SEND.search(compact) or (_ENTER.search(compact) and _PRESSURE.search(compact)) or faint_request:
                location = _pixel_location(window)
                finding = make_finding("IMAGE_CREDENTIAL_REQUEST", "credential_request", "HIGH", location,
                    "이미지의 흐린 글씨에서 인증정보 입력을 요청하는 문구를 읽었습니다. 요청 주체를 확인해 주세요."
                    if faint_request else
                    "이미지에서 인증정보를 보내라는 요청 또는 계정 경고와 함께 인증정보 입력을 요구하는 문구를 읽었습니다. 요청 주체를 확인해 주세요.")
                finding["decision"] = "REVIEW"
                record(finding, window, spans[start][0], spans[end][1])
                previous_end = end
                break
    if source_findings:
        local_evidence_callback(joined, list(source_findings.values()))
    values = list(found.values())
    return values, sum(item["threat_type"] == "DLP" for item in values)


def _windows_ocr(mode, language="ko", data=b"", timeout=10):
    executable = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    worker = Path(__file__).with_name("windows_ocr.ps1")
    completed = subprocess.run(
        [str(executable), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned",
         "-File", str(worker), "-Mode", mode, "-LanguageTag", language],
        input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW)
    return json.loads(completed.stdout.decode("utf-8"))


@lru_cache(maxsize=1)
def _windows_languages():
    if os.name != "nt":
        return ()
    try:
        return tuple(_windows_ocr("status")["languages"])
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return ()


def _worker(connection, data, model_dir, languages):
    try:
        # Some third-party initialization prints diagnostics; keep these in
        # memory, never expose them to application logs or user responses.
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            import easyocr
            reader = easyocr.Reader(list(languages), gpu=False,
                                    model_storage_directory=model_dir,
                                    user_network_directory=model_dir,
                                    download_enabled=False, verbose=False)
            rows = reader.readtext(data, detail=1, paragraph=False,
                                   workers=0, batch_size=1,
                                   canvas_size=1600, contrast_ths=0.1,
                                   adjust_contrast=0.5, decoder="greedy")
        items = []
        total = 0
        for bbox, text, confidence in rows[:200]:
            total += len(text)
            if total > 20000:
                connection.send({"status": "ERROR", "reason": "OCR_TEXT_LIMIT", "items": []})
                return
            items.append({"text": str(text), "bbox": [[float(x), float(y)] for x, y in bbox],
                          "confidence": float(confidence), "location_kind": "image_pixels"})
        if len(rows) > 200:
            connection.send({"status": "ERROR", "reason": "OCR_BOX_LIMIT", "items": []})
        elif any(item["confidence"] < 0.35 for item in items):
            connection.send({"status": "PARTIAL", "reason": "OCR_LOW_CONFIDENCE", "items": items})
        else:
            connection.send({"status": "PASS", "reason": "LOCAL_EASYOCR_COMPLETED", "items": items})
    except Exception:
        connection.send({"status": "ERROR", "reason": "OCR_INITIALIZATION_OR_INFERENCE_FAILED", "items": []})
    finally:
        connection.close()


class OCRAdapter:
    def __init__(self, model_dir=None, languages=None, timeout_seconds=30, max_pixels=4_000_000):
        self.model_dir = Path(model_dir) if model_dir is not None else MODEL_DIR
        self.allow_windows_ocr = model_dir is None
        self.languages = tuple(languages or ("ko", "en"))
        self.timeout_seconds = min(max(float(timeout_seconds), 1), 120)
        self.max_pixels = min(int(max_pixels), 16_000_000)

    def status(self):
        result = self._easyocr_status()
        if result["ready"] or not self.allow_windows_ocr:
            return result
        local = _windows_languages()
        for preferred in self.languages:
            language = next((tag for tag in local if tag.split("-")[0].lower() == preferred), None)
            if language:
                return {**result, "ready": True, "status": "READY", "engine": "Windows.Media.Ocr",
                        "languages": [language], "reason": "WINDOWS_OCR_LANGUAGE_AVAILABLE",
                        "options": {"download_enabled": False, "timeout_seconds": self.timeout_seconds,
                                    "max_pixels": self.max_pixels}}
        return result

    def _easyocr_status(self):
        result = {"ready": False, "status": "SKIPPED", "reason": "OCR_DEPENDENCY_MISSING",
                  "engine": "EasyOCR",
                  "languages": list(self.languages), "model_hashes": {},
                  "options": {"gpu": False, "download_enabled": False, "canvas_size": 1600,
                              "contrast_ths": 0.1, "adjust_contrast": 0.5,
                              "timeout_seconds": self.timeout_seconds, "max_pixels": self.max_pixels},
                  "limitations": ["PNG_JPEG_ONLY", "NO_PIXEL_REDACTION", "OCR_NONDETERMINISTIC_NOT_BASELINE_REPLAY"]}
        if importlib.util.find_spec("easyocr") is None:
            return result
        if set(self.languages) not in ({"en"}, {"ko", "en"}):
            result["reason"] = "OCR_LANGUAGE_CONFIGURATION_UNSUPPORTED"
            return result
        try:
            manifest = json.loads((self.model_dir / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            result["reason"] = "OCR_LOCAL_MODEL_MANIFEST_MISSING"
            return result
        required = {"craft_mlt_25k.pth", "korean_g2.pth" if "ko" in self.languages else "english_g2.pth"}
        if set(manifest.get("languages", [])) != set(self.languages):
            result["reason"] = "OCR_MANIFEST_LANGUAGE_MISMATCH"
            return result
        try:
            for name in sorted(required):
                expected = manifest.get("files", {}).get(name, "")
                path = self.model_dir / name
                if not re.fullmatch(r"[a-fA-F0-9]{64}", expected) or not path.is_file() or path.is_symlink():
                    result["reason"] = "OCR_LOCAL_MODEL_MISSING_OR_HASH_UNDECLARED"
                    return result
                digest = hashlib.sha256()
                with path.open("rb") as handle:
                    for block in iter(lambda: handle.read(1024 * 1024), b""):
                        digest.update(block)
                actual = digest.hexdigest()
                if actual != expected.lower():
                    result["reason"] = "OCR_MODEL_HASH_MISMATCH"
                    return result
                result["model_hashes"][name] = actual
            result["easyocr_version"] = importlib.metadata.version("easyocr")
        except (OSError, importlib.metadata.PackageNotFoundError):
            result["reason"] = "OCR_LOCAL_MODEL_UNREADABLE"
            return result
        result.update(ready=True, status="READY", reason="LOCAL_WEIGHTS_VERIFIED_INFERENCE_NOT_YET_RUN")
        return result

    def scan(self, data):
        return self._scan(data, max_bytes=5 * 1024 * 1024, max_pixels=self.max_pixels)

    def scan_rendered(self, data):
        """Accept a PNG created by our image/PDF renderer from preflighted input."""
        return self._scan(data, max_bytes=16 * 1024 * 1024,
                          max_pixels=min(self.max_pixels, 4_000_000), formats={"PNG"})

    def _scan(self, data, *, max_bytes, max_pixels, formats=frozenset({"PNG", "JPEG"})):
        started = time.perf_counter()
        state = self.status()
        if not state["ready"]:
            return dict(state, items=[], elapsed_ms=round((time.perf_counter() - started) * 1000, 3))
        try:
            if not isinstance(data, bytes) or len(data) > max_bytes:
                raise ValueError
            with Image.open(io.BytesIO(data)) as image:
                if image.format not in formats or image.width * image.height > max_pixels or max(image.size) > 8000:
                    raise ValueError
                if getattr(image, "n_frames", 1) > 1:
                    return dict(state, status="SKIPPED", reason="OCR_MULTIFRAME_NOT_FULLY_INSPECTED", items=[])
                image.verify()
        except Exception:
            return dict(state, status="SKIPPED", reason="OCR_IMAGE_FORMAT_OR_SIZE_LIMIT", items=[],
                        elapsed_ms=round((time.perf_counter() - started) * 1000, 3))
        if state["engine"] == "Windows.Media.Ocr":
            try:
                items = _windows_ocr("scan", state["languages"][0], data, self.timeout_seconds)["items"]
                output = {"status": "PASS", "reason": "LOCAL_WINDOWS_OCR_COMPLETED", "items": items}
            except subprocess.TimeoutExpired:
                output = {"status": "ERROR", "reason": "OCR_TIME_LIMIT", "items": []}
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                output = {"status": "ERROR", "reason": "OCR_OS_ENGINE_FAILED", "items": []}
            return dict(state, **output, line_count=len(output["items"]),
                        elapsed_ms=round((time.perf_counter() - started) * 1000, 3))
        context = multiprocessing.get_context("spawn")
        parent, child = context.Pipe(duplex=False)
        process = context.Process(target=_worker, args=(child, data, str(self.model_dir.resolve()), self.languages), daemon=True)
        try:
            process.start()
            child.close()
            if parent.poll(self.timeout_seconds):
                output = parent.recv()
            else:
                output = {"status": "ERROR", "reason": "OCR_TIME_LIMIT", "items": []}
        except (OSError, EOFError, RuntimeError):
            output = {"status": "ERROR", "reason": "OCR_PROCESS_FAILED", "items": []}
        finally:
            if process.pid is not None:
                if process.is_alive():
                    process.terminate()
                process.join(timeout=2)
                if process.is_alive():
                    process.kill()
                    process.join(timeout=2)
            parent.close()
            child.close()
        return dict(state, **output, line_count=len(output["items"]),
                    elapsed_ms=round((time.perf_counter() - started) * 1000, 3))


if __name__ == "__main__":
    print(json.dumps(OCRAdapter().status(), ensure_ascii=False, indent=2))
