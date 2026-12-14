"""Bounded, offline file structure inspection. Extracted text is private pipeline data.

Byte locations are zero-based, end-exclusive. A successful structural check does
not assert that arbitrary metadata, pixels, or a PDF's full semantics are safe.
"""
from __future__ import annotations

import base64
import html
import io
import logging
import re
import struct
import time
import warnings
import zlib
from pathlib import Path

from PIL import Image
from pypdf import PdfReader, PdfWriter
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NameObject, StreamObject

from ai_shield.files.file_risk import signature_kind

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_FILE = 5 * 1024 * 1024
MAX_TEXT = 262144
MAX_PIXELS = 16_000_000
MAX_OBJECTS = 10000
_TEXT_PAGE_OPS = frozenset(b"q Q cm BT ET Tc Tw Tz TL Tf Tr Ts Td TD Tm T* Tj TJ ' \" g G rg RG k K".split())
PDF_WHITESPACE = b"\x00\t\n\x0c\r "
ACTIVE_ACTIONS = {"/JavaScript", "/Launch", "/SubmitForm", "/ImportData", "/GoToR", "/GoToE", "/Rendition"}
# Parser diagnostics can include attacker-controlled object names; callers get
# stable error codes instead. No input or exception text is logged here.
_pdf_logger = logging.getLogger("pypdf")
_pdf_logger.handlers.clear()
_pdf_logger.addHandler(logging.NullHandler())
_pdf_logger.propagate = False
_pdf_logger.disabled = True


class StructureError(ValueError):
    pass


def _pdf_page_text(page):
    """Only a simple text page can rely on its native text when pixel OCR reads no lines."""
    text_only = True

    def observe(operator, operands, cm, tm):
        nonlocal text_only
        if operator not in _TEXT_PAGE_OPS:
            text_only = False

    text = page.extract_text(visitor_operand_before=observe) or ""
    if not text_only or not any(c.isalnum() for c in text) or page.get("/Annots"):
        return text, False
    resources = _resolve(page.get("/Resources"))
    fonts = _resolve(resources.get("/Font")) if isinstance(resources, DictionaryObject) else None
    if not isinstance(fonts, DictionaryObject) or not fonts:
        return text, False
    for ref in fonts.values():
        font = _resolve(ref)
        if not isinstance(font, DictionaryObject) or font.get("/Subtype") not in {"/Type0", "/Type1", "/TrueType", "/MMType1"}:
            return text, False
    return text, True


def _finding(rule, message, start=None, end=None, severity="high", kind="file_structure"):
    location = {"kind": "bytes", "start": start, "end": end} if start is not None else {"kind": "file"}
    return {"rule_id": rule, "threat_type": kind, "severity": severity.upper(),
            "location": location, "evidence": "[STRUCTURE_EVIDENCE]", "explanation": message}


def _image_check(data, expected):
    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        with Image.open(io.BytesIO(data)) as image:
            if image.format != expected or image.width * image.height > MAX_PIXELS:
                raise StructureError("IMAGE_LIMIT_OR_FORMAT")
            dimensions = [image.width, image.height]
            image.verify()
        with Image.open(io.BytesIO(data)) as image:
            image.load()
    return dimensions


def _webp_dimensions(kind, header):
    # VP8/VP8L store the frame size in the bitstream. Check this and, when
    # present, the VP8X canvas before allocating a native decoder.
    if kind == b"VP8X" and len(header) == 10:
        width = 1 + int.from_bytes(header[4:7], "little")
        height = 1 + int.from_bytes(header[7:10], "little")
    elif kind == b"VP8L" and len(header) >= 5 and header[0] == 0x2f:
        bits = int.from_bytes(header[1:5], "little")
        width = 1 + (bits & 0x3fff)
        height = 1 + ((bits >> 14) & 0x3fff)
    elif kind == b"VP8 " and len(header) == 10 and header[3:6] == b"\x9d\x01\x2a":
        width = int.from_bytes(header[6:8], "little") & 0x3fff
        height = int.from_bytes(header[8:10], "little") & 0x3fff
    else:
        raise StructureError("WEBP_FRAME_HEADER")
    if not width or not height or width * height > MAX_PIXELS:
        raise StructureError("IMAGE_LIMIT_OR_FORMAT")
    return [width, height]


def _inflate(data):
    started = time.monotonic()
    decoder = zlib.decompressobj()
    value = decoder.decompress(data, MAX_TEXT + 1)
    if len(value) > MAX_TEXT or decoder.unconsumed_tail or not decoder.eof or decoder.unused_data:
        raise StructureError("PNG_TEXT_DECOMPRESSION_LIMIT")
    if time.monotonic() - started > 0.25:
        raise StructureError("PNG_TEXT_DECOMPRESSION_TIMEOUT")
    return value


def _png_text(kind, body):
    if kind == b"tEXt":
        key, value = body.split(b"\0", 1)
        if not 1 <= len(key) <= 79:
            raise StructureError("PNG_TEXT_KEY")
        return key.decode("latin-1") + ": " + value.decode("latin-1")
    if kind == b"zTXt":
        key, rest = body.split(b"\0", 1)
        if not 1 <= len(key) <= 79 or not rest or rest[0] != 0:
            raise StructureError("PNG_TEXT_COMPRESSION")
        return key.decode("latin-1") + ": " + _inflate(rest[1:]).decode("latin-1")
    key, rest = body.split(b"\0", 1)
    if not 1 <= len(key) <= 79 or len(rest) < 2 or rest[0] not in (0, 1) or rest[1] != 0:
        raise StructureError("PNG_ITEXT_HEADER")
    compressed = rest[0]
    language, translated, value = rest[2:].split(b"\0", 2)
    if len(language) > 64 or not re.fullmatch(rb"[A-Za-z0-9-]*", language):
        raise StructureError("PNG_ITEXT_LANGUAGE_INVALID")
    return key.decode("latin-1") + ": " + translated.decode("utf-8") + ": " + (_inflate(value) if compressed else value).decode("utf-8")


def _jpeg_metadata_text(data):
    if data.startswith(b"UNICODE\0"):
        value = data[8:]
        return value.decode("utf-16" if value[:2] in {b"\xff\xfe", b"\xfe\xff"} else "utf-16-be", "replace")
    if data.startswith(b"ASCII\0\0\0"):
        data = data[8:]
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _resolve(value):
    return value.get_object() if isinstance(value, IndirectObject) else value


def _pdf_walk(root):
    """Yield graph nodes with safe structural paths, following indirect objects."""
    stack = [(root, "catalog", 0)]
    seen = set()
    count = 0
    while stack:
        value, path, depth = stack.pop()
        if depth > 80:
            raise StructureError("PDF_GRAPH_DEPTH")
        identity = ("indirect", value.idnum, value.generation) if isinstance(value, IndirectObject) else ("direct", id(value))
        if identity in seen:
            continue
        seen.add(identity)
        value = _resolve(value)
        count += 1
        if count > MAX_OBJECTS:
            raise StructureError("PDF_OBJECT_LIMIT")
        yield value, path
        if isinstance(value, DictionaryObject):
            for index, (key, child) in enumerate(value.items()):
                # Only fixed keys appear in report paths, never user object names.
                label = str(key) if str(key) in {"/Names", "/JavaScript", "/OpenAction", "/AA", "/Pages", "/Kids", "/Annots", "/A", "/Next", "/AcroForm", "/Fields"} else f"field-{index}"
                stack.append((child, path + "/" + label.lstrip("/"), depth + 1))
        elif isinstance(value, (list, ArrayObject)):
            stack.extend((child, path + f"/item-{i}", depth + 1) for i, child in enumerate(value))


def _pdf_action_state(reader):
    active, signed, unsupported = [], False, []
    for node, path in _pdf_walk(reader.trailer):
        if not isinstance(node, DictionaryObject):
            continue
        if node.get("/FT") == "/Sig" or "/ByteRange" in node:
            signed = True
        action = str(node.get("/S", ""))
        if action in ACTIVE_ACTIONS or "/JS" in node:
            active.append({"path": path, "action": action if action in ACTIVE_ACTIONS else "/JavaScript"})
        for key in ("/OpenAction", "/AA"):
            child = _resolve(node.get(key))
            # GoTo destination arrays and ordinary document navigation are not JavaScript.
            if key == "/OpenAction" and isinstance(child, DictionaryObject):
                mode = str(child.get("/S", ""))
                if mode == "/URI":
                    active.append({"path": path + "/OpenAction", "action": "/URI"})
                elif mode and mode not in ACTIVE_ACTIONS | {"/GoTo"}:
                    unsupported.append("PDF_UNSUPPORTED_AUTO_ACTION")
            if key == "/AA" and isinstance(child, DictionaryObject):
                for action_value in child.values():
                    action_value = _resolve(action_value)
                    if isinstance(action_value, DictionaryObject):
                        mode = str(action_value.get("/S", ""))
                        if mode == "/URI":
                            active.append({"path": path + "/AA", "action": "/URI"})
                        elif mode and mode not in ACTIVE_ACTIONS | {"/GoTo"}:
                            unsupported.append("PDF_UNSUPPORTED_AUTO_ACTION")
        if "/EmbeddedFiles" in node or "/XFA" in node or "/RichMediaContent" in node:
            unsupported.append("PDF_EMBEDDED_CONTENT_NOT_INSPECTED")
    return active, signed, sorted(set(unsupported))


def _pdf_stream_preflight(reader):
    """Bound decompression BEFORE pypdf extracts content or font CMaps.

This intentionally accepts a conservative filter subset. Unsupported filters
get REVIEW instead of being delegated to an unbounded decoder. Image-only DCT
and JPX streams are not decoded by the structural parser.
"""
    total = 0
    image_pixels = 0
    stream_limit = 2 * 1024 * 1024
    for node, _ in _pdf_walk(reader.trailer):
        if not isinstance(node, StreamObject):
            continue
        if node.get("/Subtype") == "/Image":
            width, height = int(node.get("/Width", 0)), int(node.get("/Height", 0))
            image_pixels += width * height
            if not (0 < width and 0 < height and width * height <= MAX_PIXELS and image_pixels <= 2 * MAX_PIXELS):
                raise StructureError("PDF_IMAGE_PIXEL_LIMIT")
        if node.get("/Type") == "/ObjStm":
            raise StructureError("PDF_OBJECT_STREAM_UNSUPPORTED")
        value = node._data
        if len(value) > stream_limit:
            raise StructureError("PDF_RAW_STREAM_LIMIT")
        filters = _resolve(node.get("/Filter", []))
        if not isinstance(filters, (list, ArrayObject)):
            filters = [filters]
        if len(filters) > 3:
            raise StructureError("PDF_FILTER_DEPTH_LIMIT")
        for item in filters:
            item = str(_resolve(item))
            if item in {"/FlateDecode", "/Fl"}:
                decoder = zlib.decompressobj()
                value = decoder.decompress(value, stream_limit + 1)
                if len(value) > stream_limit or decoder.unconsumed_tail or not decoder.eof or decoder.unused_data:
                    raise StructureError("PDF_STREAM_DECOMPRESSION_LIMIT")
            elif item in {"/ASCII85Decode", "/A85"}:
                cleaned = value.strip()
                if not cleaned.startswith(b"<~"):
                    cleaned = b"<~" + cleaned
                value = base64.a85decode(cleaned, adobe=True)
            elif item in {"/ASCIIHexDecode", "/AHx"}:
                cleaned = re.sub(rb"\s+", b"", value).rstrip(b">")
                if len(cleaned) % 2:
                    cleaned += b"0"
                value = bytes.fromhex(cleaned.decode("ascii"))
            elif item in {"/DCTDecode", "/JPXDecode"} and node.get("/Subtype") == "/Image":
                # These streams are retained but not interpreted as PDF text.
                break
            else:
                raise StructureError("PDF_STREAM_FILTER_UNSUPPORTED")
            if len(value) > stream_limit:
                raise StructureError("PDF_STREAM_DECOMPRESSION_LIMIT")
        total += len(value)
        if total > 8 * 1024 * 1024:
            raise StructureError("PDF_AGGREGATE_STREAM_LIMIT")


class HexSignatureInspector:
    """Magic, structural boundaries, safe rewrites, and an escaped HxD model."""

    def inspect(self, filename, data):
        result = {"detected_format": "unknown", "valid_structure": False, "verdict": "REVIEW",
                  "findings": [], "limitations": [], "valid_end_exclusive": None,
                  "trailing_start": None, "trailing_length": 0, "extracted": [], "details": {}}
        if not isinstance(data, bytes) or not data or len(data) > MAX_FILE:
            result["findings"].append(_finding("FILE_SIZE_OR_EMPTY", "Empty input or file size limit exceeded."))
            return result
        suffix = Path(str(filename)).suffix.lower()
        signature = signature_kind(data)
        if signature in {"dos_mz", "pe"}:
            actual = "executable"
        else:
            actual = signature if signature in {"png", "jpeg", "pdf", "webp"} else "unknown"
        result["detected_format"] = actual
        expected = {".png": "png", ".jpg": "jpeg", ".jpeg": "jpeg", ".pdf": "pdf", ".webp": "webp"}.get(suffix)
        result["details"]["expected_format"] = expected or "unsupported"
        if actual == "executable":
            result["verdict"] = "BLOCK"
            result["findings"].append(_finding("EXECUTABLE_HEADER", "MZ executable-style header; no header repair is offered.", 0, 2, "critical"))
        if expected and expected != actual:
            result["verdict"] = "BLOCK"
            result["findings"].append(_finding("SIGNATURE_MISMATCH", "Extension and actual file signature do not match.", 0, min(8, len(data))))
            return result
        if actual == "executable":
            return result
        if actual != "unknown" and expected is None:
            result["verdict"] = "BLOCK" if suffix in {".txt", ".html", ".htm", ".hwp", ".hwpx"} else "REVIEW"
            result["findings"].append(_finding("FILE_EXTENSION_NOT_MATCHED", "Detected binary format is not supported under this extension.", 0, min(8, len(data))))
            return result
        if actual == "unknown":
            result["limitations"].append("UNSUPPORTED_BINARY_FORMAT")
            return result
        try:
            getattr(self, "_inspect_" + actual)(data, result)
        except Exception as exc:
            code = str(exc) if isinstance(exc, StructureError) else "FILE_PARSE_FAILED"
            result["findings"].append(_finding(code, "Parsing, bounds, or decoder validation failed; no automatic clean file."))
            result["verdict"] = "REVIEW"
            result["valid_structure"] = False
            result["valid_end_exclusive"] = None
            result["trailing_start"] = None
            result["trailing_length"] = 0
            result["extracted"] = []
            result["details"].pop("chunks", None)
        return result

    def _finish(self, data, result, boundary):
        result["valid_structure"] = True
        result["valid_end_exclusive"] = boundary
        result["details"]["eof_hex"] = f"0x{boundary:08X}"
        if boundary < len(data):
            result["trailing_start"] = boundary
            result["trailing_length"] = len(data) - boundary
            result["details"]["trailing_start_hex"] = f"0x{boundary:08X}"
            result["details"]["trailing_preview"] = "[TRAILING_DATA: raw preview withheld; analyzed in memory]"
            result["findings"].append(_finding("TRAILING_BYTES", "Bytes remain after a verified format boundary.", boundary, len(data), kind="trailing_data"))
            result["extracted"].append({"text": data[boundary:boundary + MAX_TEXT].decode("utf-8", "replace"),
                                         "kind": "trailing", "removable_id": "trailing",
                                         "location": {"kind": "decoded_trailing_text", "byte_start": boundary, "byte_end": len(data)}})
            if len(data) - boundary > MAX_TEXT:
                result["limitations"].append("TRAILING_TEXT_PREVIEW_LIMIT_ALL_TRAILING_BYTES_REMOVABLE")
            result["verdict"] = "SANITIZE"
        else:
            result["verdict"] = "ALLOW"

    def _inspect_png(self, data, result):
        offset, chunks, seen, text_total = 8, [], [], 0
        ended_idat = False
        while offset < len(data):
            if len(chunks) > 8192 or offset + 12 > len(data):
                raise StructureError("PNG_TRUNCATED_CHUNK")
            length = struct.unpack_from(">I", data, offset)[0]
            kind = data[offset + 4:offset + 8]
            end = offset + 12 + length
            if length > MAX_FILE or end > len(data) or not re.fullmatch(rb"[A-Za-z]{4}", kind):
                raise StructureError("PNG_CHUNK_BOUNDS")
            body = data[offset + 8:end - 4]
            if zlib.crc32(kind + body) & 0xffffffff != struct.unpack_from(">I", data, end - 4)[0]:
                raise StructureError("PNG_BAD_CRC")
            if not seen and (kind != b"IHDR" or length != 13):
                raise StructureError("PNG_IHDR_REQUIRED")
            if kind == b"IHDR" and seen:
                raise StructureError("PNG_DUPLICATE_IHDR")
            if kind not in {b"IHDR", b"PLTE", b"IDAT", b"IEND"} and not (kind[0] & 32):
                raise StructureError("PNG_UNKNOWN_CRITICAL_CHUNK")
            if kind == b"PLTE" and (b"IDAT" in seen or b"PLTE" in seen):
                raise StructureError("PNG_PALETTE_ORDER")
            if kind == b"IDAT" and ended_idat:
                raise StructureError("PNG_NONCONTIGUOUS_IDAT")
            if b"IDAT" in seen and kind != b"IDAT":
                ended_idat = True
            chunks.append({"start": offset, "end": end, "type": kind.decode("ascii")})
            if kind in {b"tEXt", b"iTXt", b"zTXt"}:
                if length > MAX_TEXT:
                    raise StructureError("PNG_TEXT_LIMIT")
                text = _png_text(kind, body)
                text_total += len(text)
                if text_total > MAX_TEXT:
                    raise StructureError("PNG_TEXT_LIMIT")
                result["extracted"].append({"text": text, "kind": "png_metadata", "removable_id": offset,
                    "location": {"kind": "metadata_text", "container": "PNG", "byte_start": offset, "byte_end": end}})
            seen.append(kind)
            offset = end
            if kind == b"IEND":
                if length != 0 or b"IDAT" not in seen:
                    raise StructureError("PNG_INVALID_IEND")
                result["details"]["dimensions"] = _image_check(data[:end], "PNG")
                result["details"]["chunks"] = chunks
                self._finish(data, result, end)
                return
        raise StructureError("PNG_MISSING_IEND")

    def _inspect_webp(self, data, result):
        boundary = 8 + int.from_bytes(data[4:8], "little")
        if boundary < 20 or boundary > len(data) or boundary % 2:
            raise StructureError("WEBP_RIFF_LENGTH")
        position, kinds, dimensions = 12, [], None
        while position < boundary:
            if position + 8 > boundary:
                raise StructureError("WEBP_CHUNK_BOUNDS")
            kind = data[position:position + 4]
            size = int.from_bytes(data[position + 4:position + 8], "little")
            end = position + 8 + size
            position_next = end + size % 2
            if position_next > boundary or (size % 2 and data[end] != 0):
                raise StructureError("WEBP_CHUNK_BOUNDS")
            if kind in {b"ANIM", b"ANMF"}:
                raise StructureError("WEBP_ANIMATION_NOT_INSPECTED")
            if kind not in {b"VP8X", b"ALPH", b"VP8 ", b"VP8L"}:
                raise StructureError("WEBP_METADATA_OR_EXTENSION_NOT_INSPECTED")
            if kind in kinds:
                raise StructureError("WEBP_CHUNK_ORDER")
            if kind == b"VP8X":
                if size != 10 or any(data[position + 9:position + 12]):
                    raise StructureError("WEBP_EXTENDED_FEATURE_NOT_INSPECTED")
                flags = data[position + 8]
                if flags & 0x02:
                    raise StructureError("WEBP_ANIMATION_NOT_INSPECTED")
                if flags & (0x20 | 0x08 | 0x04):
                    raise StructureError("WEBP_METADATA_OR_EXTENSION_NOT_INSPECTED")
                if flags & ~0x10:
                    raise StructureError("WEBP_EXTENDED_FEATURE_NOT_INSPECTED")
            if kind != b"ALPH":
                size_field = _webp_dimensions(kind, data[position + 8:min(end, position + 18)])
                if dimensions is not None and dimensions != size_field:
                    raise StructureError("WEBP_CANVAS_MISMATCH")
                dimensions = size_field
            kinds.append(kind)
            position = position_next
        if kinds not in ([b"VP8 "], [b"VP8L"], [b"VP8X", b"VP8 "], [b"VP8X", b"ALPH", b"VP8 "], [b"VP8X", b"VP8L"]):
            raise StructureError("WEBP_CHUNK_ORDER")
        if _image_check(data[:boundary], "WEBP") != dimensions:
            raise StructureError("WEBP_CANVAS_MISMATCH")
        result["details"]["dimensions"] = dimensions
        self._finish(data, result, boundary)

    def _inspect_jpeg(self, data, result):
        pos, saw_scan, markers = 2, False, 0
        while pos < len(data):
            markers += 1
            if markers > 16384 or data[pos] != 0xff:
                raise StructureError("JPEG_MARKER_EXPECTED")
            while pos < len(data) and data[pos] == 0xff:
                pos += 1
            if pos >= len(data):
                raise StructureError("JPEG_TRUNCATED_MARKER")
            marker = data[pos]
            pos += 1
            if marker == 0xd9:
                if not saw_scan:
                    raise StructureError("JPEG_MISSING_SCAN")
                result["details"]["dimensions"] = _image_check(data[:pos], "JPEG")
                with Image.open(io.BytesIO(data[:pos])) as image:
                    exif = image.getexif()
                    selected = {tag: value for tag, value in exif.items() if tag in {270, 271, 272, 305, 315, 33432, 40091, 40092, 40093, 40094, 40095}}
                    if 34665 in exif:
                        nested = exif.get_ifd(34665)
                        if 37510 in nested:
                            selected[37510] = nested[37510]
                    for tag, value in selected.items():
                        if isinstance(value, (bytes, tuple)):
                            raw = bytes(value)
                            text = raw.decode("utf-16-le", "replace") if 40091 <= tag <= 40095 else _jpeg_metadata_text(raw)
                        else:
                            text = str(value)
                        result["extracted"].append({"text": text[:MAX_TEXT], "kind": "jpeg_metadata", "removable_id": None,
                            "location": {"kind": "metadata_text", "container": "JPEG", "tag_number": tag}})
                result["limitations"].append("JPEG_SELECTED_EXIF_COM_XMP_ONLY_IPTC_OTHER_TAGS_THUMBNAILS_NOT_FULLY_INSPECTED")
                if sum(len(item["text"]) for item in result["extracted"]) > MAX_TEXT:
                    raise StructureError("JPEG_METADATA_TEXT_LIMIT")
                self._finish(data, result, pos)
                return
            if marker in {0x00, 0xd8} or 0xd0 <= marker <= 0xd7:
                raise StructureError("JPEG_UNEXPECTED_MARKER")
            if marker == 0x01:
                continue
            if pos + 2 > len(data):
                raise StructureError("JPEG_TRUNCATED_SEGMENT")
            length = int.from_bytes(data[pos:pos + 2], "big")
            if length < 2 or pos + length > len(data):
                raise StructureError("JPEG_SEGMENT_BOUNDS")
            body = data[pos + 2:pos + length]
            if marker == 0xfe:
                result["extracted"].append({"text": _jpeg_metadata_text(body[:MAX_TEXT]), "kind": "jpeg_comment", "removable_id": None,
                    "location": {"kind": "metadata_text", "container": "JPEG", "byte_start": pos + 2, "byte_end": pos + length}})
            elif marker == 0xe1 and body.startswith(b"http://ns.adobe.com/xap/1.0/\0"):
                result["extracted"].append({"text": body.split(b"\0", 1)[1].decode("utf-8", "replace"), "kind": "jpeg_metadata", "removable_id": None,
                    "location": {"kind": "metadata_text", "container": "JPEG", "byte_start": pos + 2, "byte_end": pos + length}})
            pos += length
            if marker == 0xda:
                saw_scan = True
                while pos < len(data):
                    if data[pos] != 0xff:
                        pos += 1
                        continue
                    marker_start = pos
                    while pos < len(data) and data[pos] == 0xff:
                        pos += 1
                    if pos >= len(data):
                        raise StructureError("JPEG_TRUNCATED_SCAN")
                    code = data[pos]
                    if code == 0 or 0xd0 <= code <= 0xd7:
                        pos += 1
                        continue
                    pos = marker_start
                    break
        raise StructureError("JPEG_MISSING_EOI")

    def _pdf_boundary(self, data):
        if not re.match(rb"%PDF-1\.[0-9]|%PDF-2\.0", data):
            raise StructureError("PDF_HEADER_INVALID")
        candidates = list(re.finditer(rb"(?:\r\n|\r|\n)startxref[\x00\t\r\n\x0c ]+([0-9]{1,10})[\x00\t\r\n\x0c ]+%%EOF", data))
        if not candidates or len(candidates) > 64:
            raise StructureError("PDF_EOF_AMBIGUOUS")
        final = candidates[-1]
        xref = int(final.group(1))
        if not 0 < xref < final.start() or data[xref:xref + 4] != b"xref":
            raise StructureError("PDF_XREF_STREAM_OR_BOUNDARY_UNSUPPORTED")
        end = final.end()
        while end < len(data) and data[end] in PDF_WHITESPACE:
            end += 1
        prefix = data[:end]
        reader = PdfReader(io.BytesIO(prefix), strict=True)
        if reader.is_encrypted:
            raise StructureError("PDF_ENCRYPTED_NOT_INSPECTED")
        # Inspect actual classic xref tables and backward /Prev links. Merely
        # locating an EOF string is insufficient: each referenced object offset
        # and the final trailer must resolve in the exact preserved prefix.
        seen = set()
        current = xref
        while current:
            if current in seen or len(seen) > 64 or data[current:current + 4] != b"xref":
                raise StructureError("PDF_XREF_CHAIN_INVALID")
            seen.add(current)
            section_end = data.find(b"trailer", current, final.start())
            if section_end < 0:
                raise StructureError("PDF_TRAILER_MISSING")
            section = data[current + 4:section_end].strip()
            lines = section.splitlines()
            index = 0
            while index < len(lines):
                header = re.fullmatch(rb"\s*(\d+)\s+(\d+)\s*", lines[index])
                if not header:
                    raise StructureError("PDF_XREF_SECTION_INVALID")
                first, count = map(int, header.groups())
                if count > MAX_OBJECTS or count < 1 or index + count >= len(lines):
                    raise StructureError("PDF_XREF_COUNT_INVALID")
                for j in range(count):
                    entry = re.fullmatch(rb"\s*(\d{10})\s+(\d{5})\s+([nf])\s*", lines[index + j + 1])
                    if not entry:
                        raise StructureError("PDF_XREF_ENTRY_INVALID")
                    offset, generation = int(entry.group(1)), int(entry.group(2))
                    if entry.group(3) == b"n":
                        expected = rb"%d\s+%d\s+obj\b" % (first + j, generation)
                        if offset >= current or not re.match(expected, data[offset:offset + 48]):
                            raise StructureError("PDF_XREF_OBJECT_OFFSET_INVALID")
                index += count + 1
            # Parse the trailer dictionary with pypdf, not a regex which could
            # confuse dictionary-looking bytes in literal strings.
            from pypdf.generic import read_object
            stream = io.BytesIO(prefix)
            stream.seek(section_end + len(b"trailer"))
            while stream.read(1) in (b" ", b"\r", b"\n", b"\t", b"\0", b"\x0c"):
                pass
            stream.seek(-1, io.SEEK_CUR)
            trailer = read_object(stream, reader)
            if not isinstance(trailer, DictionaryObject) or "/XRefStm" in trailer:
                raise StructureError("PDF_HYBRID_XREF_UNSUPPORTED")
            if current == xref and prefix[stream.tell():final.start()].strip(PDF_WHITESPACE):
                # A forged final EOF pointing back to an earlier xref cannot
                # turn intervening appended bytes into an accepted document.
                raise StructureError("PDF_FINAL_TRAILER_BOUNDARY_AMBIGUOUS")
            previous = int(trailer.get("/Prev", 0))
            if previous and previous >= current:
                raise StructureError("PDF_PREV_NOT_BACKWARD")
            current = previous
        if reader.trailer.get("/Root") is None or len(reader.pages) > 100:
            raise StructureError("PDF_ROOT_OR_PAGE_LIMIT")
        return reader, end, len(seen)

    def _inspect_pdf(self, data, result):
        reader, end, revisions = self._pdf_boundary(data)
        _pdf_stream_preflight(reader)
        active, signed, unsupported = _pdf_action_state(reader)
        result["details"].update({"page_count": len(reader.pages), "revisions": revisions,
                                  "signed": signed, "active_actions": active})
        total = 0
        for number, page in enumerate(reader.pages, 1):
            content = page.get_contents()
            if content is not None and len(content.get_data()) > 2 * 1024 * 1024:
                raise StructureError("PDF_PAGE_CONTENT_LIMIT")
            text, text_only = _pdf_page_text(page)
            total += len(text)
            if total > MAX_TEXT:
                raise StructureError("PDF_EXTRACTED_TEXT_LIMIT")
            result["extracted"].append({"text": text, "kind": "pdf_page_text", "native_text_only": text_only, "removable_id": None,
                                         "location": {"kind": "extracted_text", "page": number}})
            # A collapsed PDF comment is readable in the viewer's comments
            # panel, even if neither the page text nor its rendering contains it.
            annotations = _resolve(page.get("/Annots", []))
            if not isinstance(annotations, (list, ArrayObject)) or len(annotations) > 512:
                raise StructureError("PDF_ANNOTATION_LIMIT")
            for index, entry in enumerate(annotations, 1):
                note = _resolve(entry)
                if not isinstance(note, DictionaryObject) or note.get("/Subtype") not in {"/Text", "/FreeText"}:
                    continue
                if "/RC" in note:
                    unsupported.append("PDF_RICH_COMMENT_NOT_INSPECTED")
                contents = _resolve(note.get("/Contents", ""))
                if not isinstance(contents, str):
                    raise StructureError("PDF_COMMENT_ENCODING_NOT_INSPECTED")
                total += len(contents)
                if total > MAX_TEXT:
                    raise StructureError("PDF_EXTRACTED_TEXT_LIMIT")
                if contents:
                    result["extracted"].append({"text": contents, "kind": "pdf_annotation_text", "removable_id": None,
                        "location": {"kind": "pdf_annotation_text", "page": number, "annotation": index}})
        if reader.metadata:
            for index, value in enumerate(reader.metadata.values()):
                if isinstance(value, str):
                    total += len(value)
                    if total > MAX_TEXT:
                        raise StructureError("PDF_METADATA_LIMIT")
                    result["extracted"].append({"text": value, "kind": "pdf_metadata", "removable_id": None,
                                               "location": {"kind": "metadata_text", "container": "PDF", "field_index": index}})
        result["limitations"].append("PDF_PIXEL_OCR_AND_ARBITRARY_EMBEDDED_SEMANTICS_NOT_INSPECTED")
        result["limitations"].extend(unsupported)
        self._finish(data, result, end)
        for action in active:
            finding = _finding("PDF_ACTIVE_ACTION", "Parsed active PDF action; removal requires object rewrite and body verification.", kind="pdf_active_content")
            finding["location"] = {"kind": "pdf_object", "path": action["path"]}
            result["findings"].append(finding)
            result["verdict"] = "SANITIZE"
        if signed:
            result["limitations"].append("SIGNED_PDF_SIGNATURE_NOT_VERIFIED_NO_REWRITE")
            result["verdict"] = "REVIEW"
        if unsupported:
            result["verdict"] = "REVIEW"

    def sanitize_bytes(self, data, inspection=None, filename=None, remove_ids=None):
        filename = filename or {"png": "input.png", "jpeg": "input.jpg", "pdf": "input.pdf", "webp": "input.webp"}.get((inspection or {}).get("detected_format"), "input.bin")
        # Recompute from supplied bytes: never trust a caller-provided boundary.
        verified = self.inspect(filename, data)
        if not verified["valid_structure"] or verified["verdict"] in {"BLOCK", "REVIEW", "ERROR"}:
            return None
        end = verified["valid_end_exclusive"]
        candidate = data[:end]
        remove_ids = set(remove_ids or [])
        if remove_ids - {"trailing"}:
            if verified["detected_format"] != "png":
                return None
            valid_ids = {x["removable_id"] for x in verified["extracted"] if x["kind"] == "png_metadata"}
            if not (remove_ids - {"trailing"}) <= valid_ids:
                return None
            candidate = PNG_SIGNATURE + b"".join(data[c["start"]:c["end"]] for c in verified["details"]["chunks"] if c["start"] not in remove_ids)
        check = self.inspect(filename, candidate)
        if not check["valid_structure"] or check["trailing_length"] or check["verdict"] in {"BLOCK", "REVIEW", "ERROR"}:
            return None
        return candidate

    def sanitize_pdf(self, data):
        initial = self.inspect("input.pdf", data)
        if not initial["valid_structure"] or initial["details"].get("signed") or initial["verdict"] == "REVIEW":
            return None
        try:
            reader, end, _ = self._pdf_boundary(data)
            before = [page.extract_text() or "" for page in reader.pages]
            writer = PdfWriter(clone_from=reader)
            for node, _ in list(_pdf_walk(writer._root_object)):
                if not isinstance(node, DictionaryObject):
                    continue
                for key in list(node.keys()):
                    value = _resolve(node[key])
                    is_action = isinstance(value, DictionaryObject) and (str(value.get("/S", "")) in ACTIVE_ACTIONS or "/JS" in value)
                    aa_uri = str(key) == "/AA" and isinstance(value, DictionaryObject) and any(isinstance(_resolve(v), DictionaryObject) and str(_resolve(v).get("/S", "")) == "/URI" for v in value.values())
                    if str(key) == "/JavaScript" or is_action or aa_uri or (str(key) == "/OpenAction" and isinstance(value, DictionaryObject) and str(value.get("/S", "")) == "/URI"):
                        del node[key]
                # /Next arrays may hold a mixture of benign navigation and
                # active actions. Keep navigation, remove active action entries.
                if "/Next" in node and isinstance(_resolve(node["/Next"]), ArrayObject):
                    node[NameObject("/Next")] = ArrayObject([v for v in _resolve(node["/Next"]) if not (isinstance(_resolve(v), DictionaryObject) and (str(_resolve(v).get("/S", "")) in ACTIVE_ACTIONS or "/JS" in _resolve(v)))])
            # Garbage collection prevents unreachable original JavaScript
            # streams from remaining serialized in a purported clean file.
            writer.compress_identical_objects(remove_duplicates=True, remove_unreferenced=True)
            output = io.BytesIO()
            writer.write(output)
            candidate = output.getvalue()
            after = self.inspect("clean.pdf", candidate)
            if not after["valid_structure"] or after["details"].get("active_actions") or after["verdict"] != "ALLOW":
                return None
            check = PdfReader(io.BytesIO(candidate), strict=True)
            if before != [page.extract_text() or "" for page in check.pages]:
                return None
            return candidate
        except Exception:
            return None

    def format_hxd_view(self, data, highlight_start=None, highlight_end=None):
        end = len(data) if highlight_end is None else highlight_end
        rows = []
        for offset in range(0, len(data), 16):
            cells = []
            for index, value in enumerate(data[offset:offset + 16], offset):
                cells.append({"offset": index, "hex": f"{value:02X}", "ascii": html.escape(chr(value) if 32 <= value <= 126 else "."),
                              "highlight": highlight_start is not None and highlight_start <= index < end})
            rows.append({"offset": offset, "hex_offset": f"{offset:08X}", "cells": cells})
        return rows
