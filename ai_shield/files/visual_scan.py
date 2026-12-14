"""On-device visual inspection of preflighted images and PDF pages."""
import io
import json
import math
import os
import re
import subprocess
import sys
from statistics import median

from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageOps

from ai_shield.shared import BASE_DIR, MAX_FILE_BYTES, make_finding

MAX_PAGES = 8
MAX_PIXELS = 4_000_000
MAX_OUTPUT = 4_000_000


def _pages(data, kind):
    if kind != "pdf":
        with Image.open(io.BytesIO(data)) as source:
            if source.width * source.height > MAX_PIXELS or getattr(source, "n_frames", 1) != 1:
                raise ValueError("VISUAL_IMAGE_LIMIT")
            oriented = ImageOps.exif_transpose(source)
            if "A" in oriented.getbands() or "transparency" in oriented.info:
                yield oriented.convert("RGBA")
            else:
                yield oriented.convert("RGB")
        return
    import pypdfium2 as pdfium
    with pdfium.PdfDocument(data) as doc:
        if not 0 < len(doc) <= MAX_PAGES:
            raise ValueError("VISUAL_PDF_PAGE_LIMIT")
        for index in range(len(doc)):
            page = doc[index]
            try:
                width, height = page.get_size()
                if not all(math.isfinite(n) and 0 < n <= 1800 for n in (width, height)):
                    raise ValueError("VISUAL_PDF_SIZE_LIMIT")
                scale = min(2, 1950 / max(width, height))
                bitmap = page.render(scale=scale, draw_annots=True)
                try:
                    yield bitmap.to_pil().convert("RGB")
                finally:
                    bitmap.close()
            finally:
                page.close()


def _background_views(bitmap):
    if bitmap.mode != "RGBA" or bitmap.getchannel("A").getextrema() == (255, 255):
        yield bitmap.convert("RGB")
        return
    # Transparent screenshots can contain black or white lettering. Only what
    # a user would see after normal alpha compositing should reach OCR and QR.
    for color in ("white", "black"):
        yield Image.alpha_composite(Image.new("RGBA", bitmap.size, color), bitmap).convert("RGB")


def _ocr_view(image):
    from ai_shield.files.ocr_adapter import OCRAdapter
    stream = io.BytesIO()
    image.save(stream, format="PNG")
    result = OCRAdapter().scan_rendered(stream.getvalue())
    return {key: result[key] for key in ("items", "engine", "status", "reason")}


def _readable(item, qr_regions=()):
    if sum(char.isalnum() for char in item["text"]) < 2:
        return False
    if qr_regions:
        xs, ys = zip(*item["bbox"])
        x, y = (min(xs) + max(xs)) / 2, (min(ys) + max(ys)) / 2
        if any(left <= x <= right and top <= y <= bottom for left, top, right, bottom in qr_regions):
            return False
    return True


def _remaining_strokes(mask, items):
    residual = mask.copy()
    pen = ImageDraw.Draw(residual)
    for item in items:
        if _readable(item):
            xs, ys = zip(*item["bbox"])
            # OCR word boxes can omit antialiased margins, especially on
            # upsampled PDF pages. Allow a small fraction of one line height.
            pad = max(4, min(18, round((max(ys) - min(ys)) * 0.18)))
            pen.rectangle((min(xs)-pad, min(ys)-pad, max(xs)+pad, max(ys)+pad), fill=0)
    return residual


def _text_bands(mask):
    """Look for line-shaped groups of faint strokes outside words already read."""
    import numpy as np

    if not mask.getbbox():
        return False
    pixels = np.asarray(mask)
    rows = np.flatnonzero(np.count_nonzero(pixels, axis=1) >= 3)
    for group in np.split(rows, np.flatnonzero(np.diff(rows) > 3) + 1):
        if len(group) < 4:
            continue
        band = pixels[group[0]:group[-1]+1]
        columns = np.flatnonzero(np.count_nonzero(band, axis=0) >= 2)
        if len(columns) < 8 or columns[-1] - columns[0] < len(group):
            continue
        # Separated groups of strokes distinguish text-like lines from a flat
        # margin, gradient or single compression speck.
        gaps = np.diff(columns) - 1
        if np.any((gaps >= 1) & (gaps <= max(8, 2 * len(group)))):
            return True
    return False


def _ink_deviation(image, gray):
    histogram = gray.histogram()
    background = max(range(256), key=histogram.__getitem__)
    if histogram[background] >= image.width * image.height / 5:
        # A one-level change in blue ink may vanish after RGB-to-gray
        # conversion. Keep the largest departure from the paper color.
        if image.mode == "RGB":
            channels = [c.histogram() for c in image.split()]
            color = tuple(max(range(256), key=c.__getitem__) for c in channels)
            red, green, blue = ImageChops.difference(image, Image.new("RGB", image.size, color)).split()
            return ImageChops.lighter(ImageChops.lighter(red, green), blue)
        return gray.point([abs(i - background) for i in range(256)])
    # Gently varying illumination is common in phone scans. Estimate the
    # local paper brightness only on predominantly smooth backgrounds.
    import numpy as np
    local = ImageChops.difference(gray, gray.filter(ImageFilter.BoxBlur(5)))
    if sum(local.histogram()[:2]) < image.width * image.height * 0.65:
        return None
    # Tile medians estimate the paper underneath a line without the bright
    # outlines a blurred copy of dark lettering would introduce.
    tile = 32
    pixels = np.asarray(gray)
    padded = np.pad(pixels, ((0, -image.height % tile), (0, -image.width % tile)), mode="edge")
    h, w = padded.shape
    tiles = padded.reshape(h // tile, tile, w // tile, tile)
    grid = np.median(tiles, axis=(1, 3)).astype("uint8")
    paper = Image.fromarray(grid).resize((w, h), Image.Resampling.BILINEAR).crop((0, 0, image.width, image.height))
    # The interpolation itself can introduce 1 or 2 levels of error in a
    # smooth ramp. Keep that baseline out of the estimated text intensity.
    return ImageChops.difference(gray, paper).point([max(0, i - 2) for i in range(256)])


def _contrast_view(image, items, *, lossy=False):
    gray = ImageOps.grayscale(image)
    deviation = _ink_deviation(image, gray)
    if deviation is not None:
        # Stretch faint ink's own intensity range even when the page also has
        # normal black text. Global min/max stretching would retain the header
        # while leaving the pale line practically unchanged.
        strong = deviation.point([255 if i > 64 else 0 for i in range(256)])
        # Lossy JPEG ringing can extend across neighboring 8×8 blocks, and
        # PDF rendering may scale those blocks. Keep it out of the faint ink.
        nonzero = [0] + [255] * 255
        halo = strong.filter(ImageFilter.BoxBlur(8)).point(nonzero)
        if lossy:
            halo = halo.filter(ImageFilter.BoxBlur(8)).point(nonzero)
        strokes = deviation.point([0] + [255] * 64 + [0] * 191)
        strokes.paste(0, mask=halo)
        if lossy:
            far_halo = halo.filter(ImageFilter.BoxBlur(12)).point(nonzero).filter(ImageFilter.BoxBlur(12)).point(nonzero)
            noise = deviation.point([255] * 5 + [0] * 251)
            strokes.paste(0, mask=ImageChops.darker(far_halo, noise))
        # Require neighboring ink pixels before treating noise as a stroke.
        neighbors = strokes.filter(ImageFilter.BoxBlur(1))
        strokes.paste(0, mask=neighbors.point([255 if i < 70 else 0 for i in range(256)]))
        strokes = _remaining_strokes(strokes, items)
        if _text_bands(strokes):
            levels = deviation.histogram(mask=strokes)
            target = sum(levels) * 0.85
            seen = 0
            for strength in range(1, 65):
                seen += levels[strength]
                if seen >= target:
                    break
            lut = [255 - min(255, round(d * 255 / strength)) for d in range(256)]
            return deviation.point(lut), strokes
    if not any(_readable(item) for item in items) and gray.getextrema()[0] != gray.getextrema()[1]:
        # Pages with uneven lighting or a photographic background can lack a
        # dominant paper color. Try a bounded contrast and sharpening pass.
        return ImageOps.autocontrast(gray, cutoff=0.1).filter(ImageFilter.UnsharpMask(2, 170, 1)), None
    return None, None


def _read_pixels(data, kind):
    import zxingcpp

    from ai_shield.files.ocr_adapter import needs_credential_reread, needs_document_reread
    pages = []
    for bitmap in _pages(data, kind):
        views, destinations, candidates, qr_regions = [], [], [], []
        recovery_attempted = False
        for display in _background_views(bitmap):
            codes = zxingcpp.read_barcodes(display, formats=zxingcpp.BarcodeFormat.QRCode)
            if len(codes) > 32 or any(len(code.bytes) > 4096 for code in codes):
                raise ValueError("VISUAL_QR_LIMIT")
            for code in codes:
                if code.text not in destinations:
                    destinations.append(code.text)
                pos = code.position
                corners = (pos.top_left, pos.top_right, pos.bottom_left, pos.bottom_right)
                bounds = (min(p.x for p in corners), min(p.y for p in corners),
                          max(p.x for p in corners), max(p.y for p in corners))
                if bounds not in qr_regions:
                    qr_regions.append(bounds)
            initial = _ocr_view(display)
            views.append(initial)
            if initial["status"] not in {"PASS", "PARTIAL"}:
                continue
            enhanced, faint_strokes = _contrast_view(display, initial["items"], lossy=kind in {"jpeg", "pdf", "webp"})
            if enhanced is not None:
                recovery_attempted = True
                recovery = _ocr_view(enhanced)
                views.append(recovery)
                if faint_strokes is not None:
                    candidates.append(faint_strokes)
                    for item in recovery["items"]:
                        xs, ys = zip(*item["bbox"])
                        bounds = (max(0, math.floor(min(xs))), max(0, math.floor(min(ys))),
                                  min(display.width, math.ceil(max(xs))), min(display.height, math.ceil(max(ys))))
                        if bounds[0] < bounds[2] and bounds[1] < bounds[3] and faint_strokes.crop(bounds).getbbox():
                            item["contrast_recovered"] = True
            document_reread = needs_document_reread(initial["items"])
            if document_reread or needs_credential_reread(initial["items"]):
                # A second rendering helps distinguish similar characters. Keep
                # both reads independent and project the new boxes to source pixels.
                heights = [max(y for x,y in item["bbox"])-min(y for x,y in item["bbox"]) for item in initial["items"]]
                scale = 1.5 if document_reread else min(1.5, max(0.5, 24 / max(1, median(heights))))
                if 0.9 < scale < 1.1:
                    scale = 1.25
                if display.width * display.height * scale**2 > MAX_PIXELS and scale > 1:
                    scale = 0.75
                width, height = max(1, round(display.width*scale)), max(1, round(display.height*scale))
                if width*height <= MAX_PIXELS and max(width,height) <= 8000:
                    retry = _ocr_view(display.resize((width, height), Image.Resampling.LANCZOS))
                    for item in retry["items"]:
                        item["bbox"] = [[x*display.width/width, y*display.height/height] for x,y in item["bbox"]]
                    views.append(retry)
        recognized = [item for view in views for item in view["items"] if _readable(item, qr_regions)]
        pages.append({"codes": destinations, "views": views, "recovery_attempted": recovery_attempted,
                      "qr_regions": qr_regions,
                      "unreadable_region": any(_text_bands(_remaining_strokes(mask, recognized)) for mask in candidates)})
    return pages


def _inspect_worker(data, kind):
    process = subprocess.run(
        [sys.executable, "-m", "ai_shield.files.visual_scan", kind],
        cwd=BASE_DIR, input=data, capture_output=True,
        timeout=65, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    if process.returncode or len(process.stdout) > MAX_OUTPUT:
        raise ValueError("VISUAL_WORKER_INCOMPLETE")
    return json.loads(process.stdout)


_QR_ACTION = re.compile(r"(?:[a-z][a-z0-9+.-]{1,31}:|//|www\.|(?:[\w-]+\.)+[a-z]{2,63}(?:[/?#:\s]|$))", re.I)


def inspect_visual(data, kind, policy, scan_text, local_evidence_callback=None, *, digital_text_pages=()):
    from ai_shield.files.ocr_adapter import inspect_ocr_lines
    summary = {"status": "ERROR", "reason": "VISUAL_WORKER_INCOMPLETE", "pages_checked": 0,
               "qr_count": 0, "line_count": 0, "engine": "로컬 OCR", "unreadable_pages": [], "recovery_pages": []}
    findings = []
    try:
        response = _inspect_worker(data, kind)
        if not response.get("pages"):
            summary["reason"] = response.get("reason", "VISUAL_WORKER_INCOMPLETE")
            return summary, findings
        incomplete = None
        for number, page in enumerate(response["pages"], 1):
            location = {"page": number} if kind == "pdf" else {}
            summary["qr_count"] += len(page["codes"])
            for code in page["codes"]:
                pos = {"kind": "qr_code", **location}
                if _QR_ACTION.match(code.strip()):
                    findings.append(make_finding("VISUAL_QR_DESTINATION", "file_risk", "MEDIUM", pos,
                        "QR 코드에 웹 주소나 앱 동작이 들어 있습니다. 목적지를 열지 않고 전달을 보류했습니다."))
                for finding in scan_text(code, policy)["findings"]:
                    findings.append({**finding, "location": pos})
            views = page.get("views", [page])
            if page.get("recovery_attempted"):
                summary["recovery_pages"].append(number)
            counted_lines, pixel_findings = set(), {}
            readable = False
            for view in views:
                if view["status"] != "PASS":
                    incomplete = view["reason"]
                if view["status"] not in {"PASS", "PARTIAL"}:
                    continue
                summary["engine"] = view.get("engine") or "로컬 OCR"
                for item in view["items"]:
                    if _readable(item, page.get("qr_regions", ())):
                        counted_lines.add((item["text"], tuple(map(tuple, item["bbox"]))))
                        readable = True
                pixel, _ = inspect_ocr_lines(view["items"], scan_text, policy, local_evidence_callback)
                for finding in pixel:
                    finding["location"].update(location)
                    key = (finding["rule_id"], tuple(map(tuple, finding["location"]["bbox"])))
                    pixel_findings[key] = finding
            findings.extend(pixel_findings.values())
            summary["line_count"] += len(counted_lines)
            if not views:
                incomplete = incomplete or "VISUAL_WORKER_INCOMPLETE"
            elif all(view["status"] == "PASS" for view in views):
                digital = kind == "pdf" and number in digital_text_pages
                if page.get("unreadable_region") or not (readable or digital):
                    summary["unreadable_pages"].append(number)
                    findings.append(make_finding("VISUAL_TEXT_UNREADABLE", "INSPECTION_LIMIT", "MEDIUM",
                        {"kind": "image_pixels", **location},
                        "화면에서 읽을 수 있는 글자를 확인하지 못했거나 흐린 부분이 남았습니다. 원본을 직접 확인해 주세요."))
                else:
                    summary["pages_checked"] += 1
        if summary["unreadable_pages"]:
            incomplete = incomplete or "VISUAL_TEXT_UNREADABLE"
        summary.update(status="ERROR" if incomplete else "PASS", reason=incomplete or "LOCAL_PIXELS_AND_QR_CHECKED")
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
        pass
    return summary, findings


if __name__ == "__main__":
    # Input arrives on stdin. OCR text and QR data travel only over the private
    # parent pipe. Neither the worker nor the report opens decoded destinations.
    try:
        source = sys.stdin.buffer.read(MAX_FILE_BYTES + 1)
        if len(sys.argv) != 2 or sys.argv[1] not in {"png", "jpeg", "pdf", "webp"} or len(source) > MAX_FILE_BYTES:
            raise ValueError("VISUAL_INPUT_LIMIT")
        result = {"pages": _read_pixels(source, sys.argv[1])}
    except Exception as exc:
        reason = str(exc)
        result = {"reason": reason if re.fullmatch("VISUAL_[A-Z_]{1,55}", reason) else "VISUAL_READER_UNAVAILABLE"}
    payload = json.dumps(result, ensure_ascii=True).encode("ascii")
    sys.stdout.buffer.write(payload if len(payload) <= MAX_OUTPUT else b'{"reason":"VISUAL_OUTPUT_LIMIT"}')
