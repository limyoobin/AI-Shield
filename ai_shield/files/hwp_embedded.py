"""Local inspection of decoded, bounded HWP BinData raster streams."""
from time import monotonic

from ai_shield.shared import MAX_FILE_BYTES, make_finding

MAX_EMBEDDED_IMAGES = 4
MAX_EMBEDDED_BYTES = MAX_FILE_BYTES
_START_WINDOW_SECONDS = 20
_RASTERS = {".png", ".jpg", ".jpeg"}


def inspect_embedded_images(images, policy, *, local_evidence_callback=None):
    """Return only decisions and locations. The caller owns the in-memory source bytes."""
    from ai_shield.core.security_core import SecurityPipeline

    scanner = SecurityPipeline(audit=False)
    details = {"image_count": len(images), "images_inspected": 0, "ocr_complete": 0,
               "unreadable_images": [], "uninspected_images": [], "lines": 0, "qr_codes": 0}
    verdict, findings, reasons = "ALLOW", [], set()
    byte_count = 0
    deadline = monotonic() + _START_WINDOW_SECONDS
    for index, (suffix, data) in enumerate(images, 1):
        if isinstance(data, bytes):
            byte_count += len(data)
        if (index > MAX_EMBEDDED_IMAGES or byte_count > MAX_EMBEDDED_BYTES or monotonic() > deadline
                or suffix not in _RASTERS or not isinstance(data, bytes) or not data):
            details["uninspected_images"].append(index)
            continue

        # The only names entering scan_file are synthetic raster names. The
        # normal preflight rejects a different signature before any dispatch.
        def collect(source, observed):
            local_evidence_callback(source, [{**f, "location": {**f["location"], "embedded_image": index}}
                                             for f in observed])

        result = scanner.scan_file("image" + suffix, data, policy, context={"visual_review": True},
                                   local_evidence_callback=collect if local_evidence_callback is not None else None)
        details["images_inspected"] += 1
        visual = result["details"].get("visual_review", {})
        details["lines"] += visual.get("line_count", 0)
        details["qr_codes"] += visual.get("qr_count", 0)
        if visual.get("status") == "PASS":
            details["ocr_complete"] += 1
        elif visual:
            details["unreadable_images"].append(index)
        else:
            details["uninspected_images"].append(index)
        for finding in result["findings"]:
            findings.append({**finding, "location": {**finding["location"], "embedded_image": index}})
        reasons.update(result["reason_codes"])
        if result["verdict"] == "BLOCK":
            verdict = "BLOCK"
        elif result["verdict"] != "ALLOW" and verdict != "BLOCK":
            # No rewritten image is inserted back into the user's HWP.
            verdict = "REVIEW"

    for group, rule, message in (
        ("unreadable_images", "HWP_EMBEDDED_IMAGE_UNREADABLE", "삽입 그림의 글자를 충분히 읽지 못해 원본 확인이 필요합니다."),
        ("uninspected_images", "HWP_EMBEDDED_IMAGE_NOT_CHECKED", "삽입 그림의 형식·구조 또는 검사 한도로 화면 검사를 마치지 못했습니다."),
    ):
        numbers = details[group]
        if numbers:
            reasons.add(rule)
            findings.append(make_finding(rule, "INSPECTION_LIMIT", "MEDIUM",
                                         {"kind": "embedded_image", "embedded_image": numbers[0]}, message))
            if verdict != "BLOCK":
                verdict = "REVIEW"
    return {"verdict": verdict, "reason_codes": sorted(reasons), "findings": findings, "details": details}
