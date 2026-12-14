"""Bounded, fail-closed HWP 5 / HWPX *text-only* inspection.

The returned ``text`` is PRIVATE INPUT for the normal text/DLP pipeline, not an
approved download. Neither this module nor a caller may deliver the original
document as a clean file. No converters, COM, network access or embedded code run.

Format references: Hancom HWP 5.0 revision 1.3, sections 3.2 and 4; Hancom's
HWPX format article (2025-02-26). This is deliberately not a rendering engine or
an antivirus verdict for the container, images, formulas, OLE or layout.
"""
from __future__ import annotations

import io
import math
import posixpath
import re
import struct
import zipfile
import zlib
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

from ai_shield.files.document_package import (
    MAX_DEPTH,
    MAX_ENTRIES,
    MAX_EXPANDED_BYTES,
    MAX_MEMBER_BYTES,
    MAX_RATIO,
    read_document_xml,
    read_document_zip,
)
from ai_shield.files.document_package import PackageBudget as _Budget
from ai_shield.files.document_package import PackageHold as _Stop
from ai_shield.files.document_package import check as _need
from ai_shield.files.document_package import safe_part_name as _safe_path
from ai_shield.shared import MAX_FILE_BYTES, MAX_TEXT_CHARS, make_finding

MAX_SECTIONS = 128
MAX_RECORDS = 100_000
CFB_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
FREE, END, FAT, DIF = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC
HP = "http://www.hancom.co.kr/hwpml/2011/paragraph"
HS = "http://www.hancom.co.kr/hwpml/2011/section"
OPF = "http://www.idpf.org/2007/opf"
CONTAINER = "{urn:oasis:names:tc:opendocument:xmlns:container}"
HWPX_ROOTFILES = {
    "contents/content.hpf": "application/hwpml-package+xml",
    "preview/prvtext.txt": "text/plain",
    "meta-inf/container.rdf": "application/rdf+xml",
}

_LIMITATIONS = [
    "텍스트 전용 검사입니다. HWP/HWPX 원본 파일은 정제 파일로 제공하지 않습니다.",
    "추출한 본문은 문맥·민감정보 검사를 다시 통과해야 TXT로 제공됩니다.",
    "페이지 배치·서식·수식·이미지 속 글자·첨부 개체의 내용은 검사 범위에 포함되지 않습니다.",
    "표·머리말·꼬리말의 글자는 저장 순서로 읽으며 화면의 읽기 순서와 다를 수 있습니다.",
]
_MESSAGES = {
    "INPUT_LIMIT": "문서 크기가 안전 검사 한도를 초과했습니다.",
    "FORMAT_MISMATCH": "확장자와 문서 내부 형식이 일치하지 않습니다.",
    "UNSUPPORTED_VERSION": "지원하지 않는 한글 문서 버전입니다.",
    "PARSER_UNAVAILABLE": "한글 문서 검사에 필요한 로컬 구성요소를 사용할 수 없습니다.",
    "CONTAINER_INVALID": "문서 컨테이너 구조가 손상되었거나 서로 충돌합니다.",
    "RESOURCE_LIMIT": "문서의 압축 해제량 또는 내부 구조가 안전 검사 한도를 초과했습니다.",
    "PROTECTED_DOCUMENT": "암호·배포·DRM 또는 개인정보 보호 문서는 본문을 확인할 수 없어 검토가 필요합니다.",
    "UNSUPPORTED_FEATURE": "현재 텍스트 검사기가 확인할 수 없는 문서 기능이 있습니다.",
    "ACTIVE_CONTENT": "스크립트 또는 실행 가능한 문서 구성요소가 있어 처리를 중단했습니다.",
    "EXTERNAL_REFERENCE": "외부 문서 또는 리소스 연결이 있어 검토가 필요합니다.",
    "EMBEDDED_OBJECT": "첨부 개체 또는 미지원 바이너리 구성요소가 있어 검토가 필요합니다.",
    "UNSAFE_XML": "외부 개체 또는 문서 유형 선언이 포함된 XML은 처리하지 않습니다.",
    "INVALID_XML": "문서 XML의 구조를 정상적으로 확인할 수 없습니다.",
    "PACKAGE_INDEX": "HWPX의 본문 또는 보조 파일 목록이 실제 패키지와 일치하지 않거나 지원 범위를 벗어났어요.",
    "UNSAFE_ARCHIVE_PATH": "압축 문서 안에 중복·모호한 경로나 안전하지 않은 항목이 있습니다.",
    "INVALID_RECORD": "문단 레코드 또는 문자 구조가 손상되어 전체 본문을 확인할 수 없습니다.",
    "NO_TEXT": "검사 가능한 본문 텍스트가 없습니다. 이미지 문서 여부를 확인해 주세요.",
    "TEXT_LIMIT": "추출한 본문이 텍스트 검사 한도를 초과하여 부분 결과를 제공하지 않습니다.",
    "BINARY_OMITTED": "문서 안의 이미지·바이너리는 실행하거나 전달하지 않으며 텍스트 검사에서 제외했습니다.",
    "MAIL_LINK_REVIEW": "본문에서 메일 작성 링크를 확인했습니다. 수신처를 확인할 수 있도록 원본 전달을 보류했습니다.",
    "EMBEDDED_IMAGE_UNREADABLE": "한글 문서에 삽입된 그림에서 글자를 충분히 읽지 못해 검토가 필요합니다.",
    "EMBEDDED_IMAGE_NOT_CHECKED": "한글 문서에 삽입된 그림 중 검사하지 못한 항목이 있어 검토가 필요합니다.",
    "EMBEDDED_IMAGE_BLOCKED": "한글 문서 안의 그림 파일이 보안 차단 기준에 해당합니다. 해당 항목의 형식과 검사 근거를 확인하세요.",
}


def hangul_hold_message(reason_codes: list[str]) -> str | None:
    """Explain a known parser decision without exposing document data."""
    if "HWP_EMBEDDED_IMAGE_BLOCKED" in reason_codes:
        return _MESSAGES["EMBEDDED_IMAGE_BLOCKED"]
    for reason in reason_codes:
        if not reason.startswith("HWP_"):
            continue
        code = reason[4:]
        if code not in _MESSAGES or code == "BINARY_OMITTED":
            continue
        message = _MESSAGES[code]
        if code == "PROTECTED_DOCUMENT":
            return message + " 열람 권한이 있다면 작성자에게 검사 가능한 사본을 요청하세요."
        if code in {"PACKAGE_INDEX", "INVALID_XML", "INVALID_RECORD", "CONTAINER_INVALID", "UNSUPPORTED_VERSION", "UNSUPPORTED_FEATURE"}:
            return message + " 신뢰하는 원본이라면 한글에서 새 HWPX로 저장한 사본으로 다시 검사할 수 있어요."
        return message
    return None


def _finding(code: str, status: str = "REVIEW") -> dict:
    return make_finding("HWP_" + code, "document_structure",
                        "HIGH" if status == "BLOCK" else "LOW" if code == "BINARY_OMITTED" else "MEDIUM",
                        {"source": "file", "scope": "document_container"}, _MESSAGES[code])


def _result(fmt: str, status: str, *, text: str | None = None,
            codes: list[str] | None = None, details: dict | None = None) -> dict:
    codes = list(dict.fromkeys(codes or []))
    return {"status": status, "text": text if status == "EXTRACTED" else None,
            "format": fmt, "findings": [_finding(code, status) for code in codes],
            "reason_codes": ["HWP_" + code for code in codes],
            "limitations": list(_LIMITATIONS),
            "details": {"text_only": True, "original_file_available": False,
                        "parser": "bounded-hangul-3", **(details or {})}}


def _inflate(data: bytes, budget: _Budget, *, output_limit=MAX_MEMBER_BYTES) -> bytes:
    """Raw DEFLATE, with output bounded before allocating an inflated stream."""
    limit = min(output_limit, MAX_MEMBER_BYTES, MAX_EXPANDED_BYTES - budget.expanded)
    decoder = zlib.decompressobj(-15)
    try:
        out = decoder.decompress(data, limit + 1)
        _need(len(out) <= limit and not decoder.unconsumed_tail, "RESOURCE_LIMIT")
        _need(decoder.eof, "INVALID_RECORD")
        if decoder.unused_data:
            trailer = struct.pack("<II", zlib.crc32(out), len(out))
            _need(decoder.unused_data == trailer, "INVALID_RECORD")
    except zlib.error:
        raise _Stop("INVALID_RECORD") from None
    _need(len(out) <= max(64 * 1024, len(data) * MAX_RATIO), "RESOURCE_LIMIT")
    budget.expand(len(out))
    return out


class _CFB:
    """Validate allocation chains and directory graph *before* olefile traversal.

    Exact chain lengths, exclusive sector ownership and bounded iterative walks
    also cover cyclic FAT/miniFAT links and cross-linked or orphan directory
    entries. Stream data is subsequently read by olefile for format consistency.
    """
    def __init__(self, data: bytes):
        self.data, self.claimed, self.mini_claimed = data, set(), set()
        _need(len(data) >= 512 and data[:8] == CFB_MAGIC)
        major, order, shift, mini_shift = struct.unpack_from("<4H", data, 26)
        _need((major, shift) in {(3, 9), (4, 12)} and order == 0xFFFE and mini_shift == 6)
        self.sector_size = 1 << shift
        _need(len(data) % self.sector_size == 0 and len(data) >= self.sector_size * 2)
        self.count = len(data) // self.sector_size - 1
        ndir, nfat, first_dir, _, cutoff, first_mini, nmini, first_dif, ndif = struct.unpack_from("<9I", data, 40)
        _need(cutoff == 4096 and 0 < nfat <= self.count and ndif <= self.count and nmini <= self.count)
        _need((major == 3 and ndir == 0) or (major == 4 and 0 < ndir <= self.count))
        fats = [x for x in struct.unpack_from("<109I", data, 76) if x != FREE]
        dif = first_dif
        for _ in range(ndif):
            self._claim(dif)
            values = struct.unpack("<" + "I" * (self.sector_size // 4), self._sector(dif))
            fats.extend(x for x in values[:-1] if x != FREE)
            dif = values[-1]
        _need(dif in {END, FREE} and (ndif > 0 or first_dif in {END, FREE}))
        _need(len(fats) == nfat)
        for sid in fats:
            self._claim(sid)
        self.fat = []
        for sid in fats:
            self.fat.extend(struct.unpack("<" + "I" * (self.sector_size // 4), self._sector(sid)))
        _need(len(self.fat) >= self.count)
        _need(all(self.fat[sid] == FAT for sid in fats))
        raw_dir = self._read_chain(first_dir, self.fat, None, self.claimed)
        _need(len(raw_dir) <= MAX_ENTRIES * 128, "RESOURCE_LIMIT")
        if major == 4:
            _need(len(raw_dir) == ndir * self.sector_size)
        self.entries = []
        for offset in range(0, len(raw_dir), 128):
            raw = raw_dir[offset:offset + 128]
            name_len, kind = struct.unpack_from("<HB", raw, 64)
            if kind == 0:
                self.entries.append(None)
                continue
            _need(kind in {1, 2, 5} and 2 <= name_len <= 64 and name_len % 2 == 0)
            _need(raw[name_len - 2:name_len] == b"\0\0")
            try:
                name = raw[:name_len - 2].decode("utf-16-le", "strict")
            except UnicodeError:
                raise _Stop("CONTAINER_INVALID") from None
            _need(name and not any(c in name for c in "/\\:\0") and name not in {".", ".."})
            left, right, child = struct.unpack_from("<3I", raw, 68)
            start, size = struct.unpack_from("<IQ", raw, 116)
            _need(size <= MAX_MEMBER_BYTES, "RESOURCE_LIMIT")
            _need(major != 3 or size <= 0xFFFFFFFF)
            _need(kind != 1 or size == 0)
            self.entries.append((name, kind, left, right, child, start, size))
        _need(self.entries and self.entries[0] and self.entries[0][1] == 5)
        root = self.entries[0]
        _need(root[2] == FREE and root[3] == FREE)
        self.paths = {}
        visited = {0}
        stack = [(root[4], (), 0)]
        while stack:
            sid, parent, depth = stack.pop()
            if sid == FREE:
                continue
            _need(depth <= MAX_DEPTH, "RESOURCE_LIMIT")
            _need(0 < sid < len(self.entries) and sid not in visited and self.entries[sid] is not None)
            visited.add(sid)
            entry = self.entries[sid]
            name, kind, left, right, child, start, size = entry
            _need(kind in {1, 2})
            path = parent + (name,)
            key = "/".join(path).casefold()
            _need(key not in self.paths, "UNSAFE_ARCHIVE_PATH")
            self.paths[key] = (path, kind, start, size)
            stack.extend([(right, parent, depth + 1), (left, parent, depth + 1)])
            if kind == 1:
                stack.append((child, path, depth + 1))
            else:
                _need(child == FREE)
        _need(all(entry is None or i in visited for i, entry in enumerate(self.entries)))
        mini_raw = self._read_chain(first_mini, self.fat, nmini * self.sector_size, self.claimed)
        self.minifat = list(struct.unpack("<" + "I" * (len(mini_raw) // 4), mini_raw))
        self.ministream = self._read_chain(root[5], self.fat, root[6], self.claimed)
        total = 0
        for path, kind, start, size in self.paths.values():
            if kind != 2:
                continue
            total += size
            _need(total <= MAX_EXPANDED_BYTES, "RESOURCE_LIMIT")
            if size < cutoff:
                self._read_chain(start, self.minifat, size, self.mini_claimed, mini=True)
            else:
                self._read_chain(start, self.fat, size, self.claimed)

    def _sector(self, sid):
        _need(0 <= sid < self.count)
        return self.data[(sid + 1) * self.sector_size:(sid + 2) * self.sector_size]

    def _claim(self, sid):
        _need(0 <= sid < self.count and sid not in self.claimed)
        self.claimed.add(sid)

    def _read_chain(self, start, table, size, ownership, mini=False):
        unit = 64 if mini else self.sector_size
        if size == 0:
            _need(start in {END, FREE, 0})
            return b""
        count = math.ceil(size / unit) if size is not None else min(self.count, MAX_ENTRIES * 128 // unit)
        chunks, sid = [], start
        for _ in range(count):
            if sid == END and size is None:
                break
            max_sector = math.ceil(len(self.ministream) / 64) if mini else self.count
            _need(0 <= sid < len(table) and sid < max_sector and sid not in ownership)
            ownership.add(sid)
            chunks.append(self.ministream[sid * 64:(sid + 1) * 64] if mini else self._sector(sid))
            sid = table[sid]
        _need(sid == END)
        raw = b"".join(chunks)
        _need(size is None or len(raw) >= size)
        return raw if size is None else raw[:size]


def _paragraph(payload: bytes) -> str:
    _need(len(payload) % 2 == 0, "INVALID_RECORD")
    output = bytearray()
    index = 0
    while index < len(payload):
        value = struct.unpack_from("<H", payload, index)[0]
        if 1 <= value <= 23 and value not in {10, 13}:
            _need(index + 16 <= len(payload), "INVALID_RECORD")
            _need(struct.unpack_from("<H", payload, index + 14)[0] == value, "INVALID_RECORD")
            if value == 9:
                output.extend(b"\t\0")
            index += 16
        else:
            if value >= 32:
                output.extend(payload[index:index + 2])
            elif value in {10, 13}:
                output.extend(b"\n\0")
            elif value == 24:
                output.extend(b"-\0")
            elif value in {30, 31}:
                output.extend(b" \0")
            else:
                # Unusable/reserved character controls must not hide text.
                raise _Stop("INVALID_RECORD")
            index += 2
    try:
        return output.decode("utf-16-le", "strict").rstrip("\n")
    except UnicodeError:
        raise _Stop("INVALID_RECORD") from None


def _implicit_empty_paragraph(data, start, size, level):
    # Some HWP 5 writers count only PARA_BREAK and omit PARA_TEXT for an
    # empty table cell. Confirm its empty layout before accepting that case.
    if struct.unpack_from("<I", data, start + 4)[0] or struct.unpack_from("<3H", data, start + 12) != (1, 0, 1):
        return False
    child_level = (level + 1) << 10
    shape = start + size
    line = shape + 12
    return (line + 40 <= len(data)
            and struct.unpack_from("<II", data, shape) == (68 | child_level | (8 << 20), 0)
            and struct.unpack_from("<II", data, line) == (69 | child_level | (36 << 20), 0))


def _plain_mail_field(payload):
    # The field command and its two optional framing variants are inspected in
    # memory. Only a single mailbox with no query or extra action is recognized.
    if len(payload) < 15 or payload[:4] != b"klh%":
        return False
    flags, extra, length = struct.unpack_from("<IBH", payload, 4)
    if flags & ~0xf801 or extra or length > 270:
        return False
    end = 11 + 2 * length
    if len(payload) != end + 4 and not (len(payload) == end + 8 and payload[-4:] == bytes(4)):
        return False
    try:
        command = payload[11:end].decode("utf-16-le")
    except UnicodeError:
        return False
    return bool(re.fullmatch(r"mailto:[a-z0-9._+-]{1,64}@[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:;2;0;0)?",
                             command, re.I | re.ASCII))


def _records(data: bytes, budget: _Budget, body: bool, *, review_codes=None, bin_modes=None) -> list[str]:
    index, values, saw_header, pending = 0, [], False, None
    mapping_count, binary_ids, mail_level = None, set(), None
    while index < len(data):
        _need(index + 4 <= len(data), "INVALID_RECORD")
        header = struct.unpack_from("<I", data, index)[0]
        index += 4
        tag, level, size = header & 1023, (header >> 10) & 1023, header >> 20
        if size == 4095:
            _need(index + 4 <= len(data), "INVALID_RECORD")
            size = struct.unpack_from("<I", data, index)[0]
            index += 4
        _need(index + size <= len(data) and tag >= 16, "INVALID_RECORD")
        _need(level <= MAX_DEPTH and size <= MAX_MEMBER_BYTES, "RESOURCE_LIMIT")
        budget.records += 1
        _need(budget.records <= MAX_RECORDS, "RESOURCE_LIMIT")
        if mail_level is not None:
            _need(level <= mail_level, "EXTERNAL_REFERENCE")
            mail_level = None
        if body and tag == 66:
            _need(pending is None or pending[1] == 0, "INVALID_RECORD")
            _need(size >= 22, "INVALID_RECORD")
            saw_header = True
            count = struct.unpack_from("<I", data, index)[0] & 0x7FFFFFFF
            pending = (level, count)
            if count == 1 and _implicit_empty_paragraph(data, index, size, level):
                budget.text("\n")
                values.append("")
                pending = None
        if body and tag == 67:
            _need(pending is not None and level == pending[0] + 1 and size == pending[1] * 2, "INVALID_RECORD")
            value = _paragraph(data[index:index + size])
            budget.text(value + "\n")
            values.append(value)
            pending = None
        if body and tag in {84, 98}:
            raise _Stop("EMBEDDED_OBJECT")
        if body and tag == 71 and data[index:index + 4] in {b"%hlk", b"klh%"}:
            _need(review_codes is not None and _plain_mail_field(data[index:index + size]), "EXTERNAL_REFERENCE")
            if "EXTERNAL_REFERENCE" not in review_codes:
                review_codes.append("EXTERNAL_REFERENCE")
            mail_level = level
        if not body and tag == 17:
            # HWP 5 tables 13, 15 and 17: ID_MAPPINGS starts with a count;
            # the *next tag number* identifies a binary descriptor.
            _need(mapping_count is None and level == 0 and size >= 4 and size % 4 == 0, "INVALID_RECORD")
            mapping_count = struct.unpack_from("<i", data, index)[0]
            _need(0 <= mapping_count <= MAX_ENTRIES, "RESOURCE_LIMIT")
        if not body and tag == 18:
            _need(size >= 2, "INVALID_RECORD")
            attributes = struct.unpack_from("<H", data, index)[0]
            kind = attributes & 15
            _need(kind != 0, "EXTERNAL_REFERENCE")
            _need(kind == 1, "EMBEDDED_OBJECT")
            _need(size >= 6, "INVALID_RECORD")
            mode = (attributes >> 4) & 3
            _need(mode != 3 and not attributes & ~0x033f, "UNSUPPORTED_FEATURE")
            binary_id, length = struct.unpack_from("<2H", data, index + 2)
            _need(binary_id and binary_id not in binary_ids and 0 < length <= 8 and size == 6 + length * 2, "INVALID_RECORD")
            try:
                ext = data[index + 6:index + size].decode("utf-16-le", "strict").lower()
            except UnicodeError:
                raise _Stop("INVALID_RECORD") from None
            _need(ext in {"png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff", "wmf", "emf"}, "EMBEDDED_OBJECT")
            binary_ids.add(binary_id)
            if bin_modes is not None:
                bin_modes[f"bindata/bin{binary_id:04x}.{ext}"] = mode
        index += size
    _need(not body or saw_header, "INVALID_RECORD")
    _need(pending is None or pending[1] == 0, "INVALID_RECORD")
    _need(mapping_count is None or mapping_count == len(binary_ids), "INVALID_RECORD")
    return values


def _hwp(data: bytes, budget: _Budget, images=None):
    if data.startswith(b"HWP Document File"):
        raise _Stop("UNSUPPORTED_VERSION")
    _need(data.startswith(CFB_MAGIC), "FORMAT_MISMATCH", "BLOCK")
    try:
        import olefile
    except ImportError:
        raise _Stop("PARSER_UNAVAILABLE") from None
    cfb = _CFB(data)
    paths = cfb.paths
    _need("fileheader" in paths and "docinfo" in paths)
    with olefile.OleFileIO(io.BytesIO(data), raise_defects=olefile.DEFECT_INCORRECT) as ole:
        def read(key):
            path, kind, _, size = paths[key]
            _need(kind == 2)
            value = ole.openstream(list(path)).read(MAX_MEMBER_BYTES + 1)
            _need(len(value) == size)
            return value
        header = read("fileheader")
        _need(len(header) == 256 and header[:32] == b"HWP Document File".ljust(32, b"\0"))
        version, flags = struct.unpack_from("<II", header, 32)
        _need(version >> 24 == 5, "UNSUPPORTED_VERSION")
        _need(not flags & ((1 << 1) | (1 << 2) | (1 << 4) | (1 << 8) | (1 << 10) | (1 << 13)), "PROTECTED_DOCUMENT")
        _need(not flags & (1 << 3), "ACTIVE_CONTENT", "BLOCK")
        unsupported = (1 << 5) | (1 << 6) | (1 << 7) | (1 << 9) | (1 << 14) | (1 << 16) | 0xFFFC0000
        _need(not flags & unsupported, "UNSUPPORTED_FEATURE")
        from ai_shield.files.hwp_storage import validate_hwp_auxiliary_streams
        compressed = bool(flags & 1)
        auxiliary = validate_hwp_auxiliary_streams(paths, read, compressed=compressed, inflate=lambda buf: _inflate(buf, budget))
        binary_keys = []
        for key, (path, kind, _, size) in paths.items():
            if kind != 2 or key in auxiliary:
                continue
            _need(not key.startswith(("scripts/", "vba/")), "ACTIVE_CONTENT", "BLOCK")
            _need(not key.startswith(("viewtext/", "dochistory/", "xmltemplate/")), "UNSUPPORTED_FEATURE")
            _need(not key.startswith("docoptions/"), "EXTERNAL_REFERENCE")
            if key.startswith("bindata/"):
                binary_keys.append(key)
                _need(PurePosixPath(key).suffix.casefold() in {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".wmf", ".emf"}, "EMBEDDED_OBJECT")
            else:
                _need(key in {"fileheader", "docinfo", "prvtext", "prvimage", "\x05hwpsummaryinformation", "\x05hwpsummaryinfomation"} or key.startswith("bodytext/"), "UNSUPPORTED_FEATURE")
        docinfo = read("docinfo")
        if compressed:
            docinfo = _inflate(docinfo, budget)
        else:
            budget.expand(len(docinfo))
        bin_modes = {}
        _records(docinfo, budget, body=False, bin_modes=bin_modes)
        section_keys = [key for key in paths if re.fullmatch(r"bodytext/section\d+", key)]
        _need(0 < len(section_keys) <= MAX_SECTIONS, "RESOURCE_LIMIT")
        section_keys.sort(key=lambda key: int(key.rsplit("section", 1)[1]))
        _need([int(key.rsplit("section", 1)[1]) for key in section_keys] == list(range(len(section_keys))))
        _need(all(re.fullmatch(r"bodytext/section\d+", key) for key, (_, kind, _, _) in paths.items() if kind == 2 and key.startswith("bodytext/")))
        paragraphs = []
        review_codes = []
        for key in section_keys:
            content = read(key)
            if compressed:
                content = _inflate(content, budget)
            else:
                budget.expand(len(content))
            paragraphs.extend(_records(content, budget, body=True, review_codes=review_codes))
        if images is not None:
            from ai_shield.files.hwp_embedded import MAX_EMBEDDED_BYTES, MAX_EMBEDDED_IMAGES
            keys = sorted(set(binary_keys) | set(bin_modes))
            remaining = MAX_EMBEDDED_BYTES
            for key in keys:
                suffix = PurePosixPath(key).suffix
                payload = None
                if (len(keys) <= MAX_EMBEDDED_IMAGES and key in paths and paths[key][1] == 2 and key in bin_modes
                        and suffix in {".png", ".jpg", ".jpeg"} and 0 < paths[key][3] <= MAX_MEMBER_BYTES):
                    raw = read(key)
                    mode = bin_modes[key]
                    if mode == 1 or (mode == 0 and compressed):
                        payload = _inflate(raw, budget, output_limit=remaining)
                    elif len(raw) <= remaining:
                        budget.expand(len(raw))
                        payload = raw
                    if payload is not None:
                        remaining -= len(payload)
                images.append((suffix, payload))
        _need(not ole.parsing_issues)
    return "\n".join(paragraphs), len(binary_keys), {"version_major": 5, "compressed": compressed,
            "section_count": len(section_keys), "record_count": budget.records,
            "mail_links_require_review": "EXTERNAL_REFERENCE" in review_codes}


def _local(value: str) -> str:
    return value.rsplit("}", 1)[-1].casefold()


def _inspect_xml_node(node):
    tag = _local(node.tag)
    _need(tag not in {"script", "javascript", "macro", "vbaproject", "eventlistener"}, "ACTIVE_CONTENT", "BLOCK")
    _need(tag not in {"ole", "oleobject", "object", "binarydata", "embed", "video", "audio"}, "EMBEDDED_OBJECT")
    _need(tag not in {"encryption-data", "encrypteddata", "encryption", "drm", "encrypt"}, "PROTECTED_DOCUMENT")
    for key, value in node.attrib.items():
        attr = _local(key)
        stripped = value.strip()
        _need(not attr.startswith("on") or attr not in {"onload", "onclick", "onerror", "onopen"}, "ACTIVE_CONTENT", "BLOCK")
        if attr in {"href", "src", "target", "full-path", "path", "url", "source", "base"}:
            url = urlsplit(stripped)
            _need(not url.scheme and not url.netloc and not stripped.startswith(("/", "\\")), "EXTERNAL_REFERENCE")
            _need(".." not in unquote(stripped).replace("\\", "/").split("/"), "EXTERNAL_REFERENCE")
        if attr == "command" and re.search(r"(?i)(https?:|file:|javascript:|\\\\|HYPERLINK)", stripped):
            raise _Stop("EXTERNAL_REFERENCE")
        if attr == "media-type":
            _need(not any(word in stripped.casefold() for word in ("javascript", "vbscript", "executable")), "ACTIVE_CONTENT", "BLOCK")
            _need(not any(word in stripped.casefold() for word in ("oleobject", "ole-object", "ms-office")), "EMBEDDED_OBJECT")


def _check_rootfiles(container, members):
    # Standard packages can index a plain-text preview and RDF metadata alongside
    # the one authoritative content package. Neither supplies body paragraphs.
    _need(container.tag == CONTAINER + "container", "PACKAGE_INDEX")
    lists = container.findall(CONTAINER + "rootfiles")
    _need(len(lists) == 1, "PACKAGE_INDEX")
    seen = set()
    for entry in lists[0]:
        _need(entry.tag == CONTAINER + "rootfile", "PACKAGE_INDEX")
        path = entry.get("full-path", "")
        _need(bool(path), "PACKAGE_INDEX")
        key = _safe_path(path)
        _need(key in HWPX_ROOTFILES and key in members and key not in seen, "PACKAGE_INDEX")
        media_type = entry.get("media-type")
        _need(media_type == HWPX_ROOTFILES[key] or
              (media_type is None and key == "contents/content.hpf"), "PACKAGE_INDEX")
        seen.add(key)
    _need("contents/content.hpf" in seen, "PACKAGE_INDEX")
    _need(sum(_local(e.tag) == "rootfile" for e in container.iter()) == len(seen), "PACKAGE_INDEX")


def _hwpx(data: bytes, budget: _Budget):
    members, entry_count = read_document_zip(data, budget)
    xmls, binaries = {}, 0
    for key, raw in members.items():
        suffix = PurePosixPath(key).suffix
        _need(not key.startswith(("scripts/", "vba/")) and suffix not in {".js", ".vbs", ".exe", ".dll", ".ps1", ".bat", ".cmd", ".html", ".hta"}, "ACTIVE_CONTENT", "BLOCK")
        _need(key not in {"meta-inf/encryption.xml", "meta-inf/signatures.xml"}, "PROTECTED_DOCUMENT")
        if suffix in {".xml", ".hpf", ".rels"} or key == "meta-inf/container.rdf":
            xmls[key] = read_document_xml(raw, budget, _inspect_xml_node)
        elif key.startswith("bindata/"):
            binaries += 1
            _need(suffix in {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".wmf", ".emf"}, "EMBEDDED_OBJECT")
    _need(members.get("mimetype") == b"application/hwp+zip", "FORMAT_MISMATCH", "BLOCK")
    _need(all(key in xmls for key in ("version.xml", "meta-inf/container.xml", "contents/content.hpf", "contents/header.xml")))
    _need(xmls["version.xml"].tag == "{http://www.hancom.co.kr/hwpml/2011/version}HCFVersion", "INVALID_XML")
    _need(xmls["contents/header.xml"].tag == "{http://www.hancom.co.kr/hwpml/2011/head}head", "INVALID_XML")
    _check_rootfiles(xmls["meta-inf/container.xml"], members)
    package = xmls["contents/content.hpf"]
    # Hancom writers use both spellings of the OPF namespace URI.
    _need(package.tag in {f"{{{OPF}}}package", f"{{{OPF}/}}package"}, "INVALID_XML")
    opf = package.tag[:package.tag.index("}") + 1]
    manifest = package.find(opf + "manifest")
    spine = package.find(opf + "spine")
    _need(manifest is not None and spine is not None, "INVALID_XML")
    manifest_paths, ids = {}, set()
    for item in manifest:
        _need(item.tag == opf + "item", "INVALID_XML")
        ident, href = item.get("id", ""), item.get("href", "")
        _need(ident and ident not in ids and href, "INVALID_XML")
        ids.add(ident)
        _safe_path(href)
        # Hancom packages commonly use Contents/... package-root paths;
        # relative section0.xml paths are also resolved against content.hpf.
        key = href.casefold()
        if key not in members:
            key = posixpath.join("contents", key)
        _need(key in members, "INVALID_XML")
        manifest_paths[ident] = key
    sections = []
    for itemref in spine:
        _need(itemref.tag == opf + "itemref", "INVALID_XML")
        key = manifest_paths.get(itemref.get("idref"))
        _need(key is not None, "INVALID_XML")
        if re.fullmatch(r"contents/section\d+\.xml", key):
            _need(key not in sections, "INVALID_XML")
            sections.append(key)
    all_sections = {key for key in xmls if re.fullmatch(r"contents/section\d+\.xml", key)}
    _need(0 < len(sections) <= MAX_SECTIONS and set(sections) == all_sections, "INVALID_XML")
    paragraphs = []
    for key in sections:
        root = xmls[key]
        _need(root.tag == "{" + HS + "}sec", "INVALID_XML")
        # Walk start/end events: text from nested table/header paragraphs is
        # included once and gets a boundary at its own paragraph end.
        stack = [(root, False)]
        while stack:
            node, closing = stack.pop()
            if isinstance(node, str):
                budget.text(node)
                paragraphs.append(node)
                continue
            if closing:
                if node.tag == "{" + HP + "}p":
                    budget.text("\n")
                    paragraphs.append("\n")
                continue
            if node.tag == "{" + HP + "}p" and paragraphs and not paragraphs[-1].endswith("\n"):
                budget.text("\n")
                paragraphs.append("\n")
            if node.tag == "{" + HP + "}t" and node.text:
                budget.text(node.text)
                paragraphs.append(node.text)
            elif node.tag in {"{" + HP + "}" + name for name in ("lineBreak", "tab", "fwSpace", "nbSpace")}:
                value = {"linebreak": "\n", "tab": "\t", "fwspace": " ", "nbspace": " "}[_local(node.tag)]
                budget.text(value)
                paragraphs.append(value)
            stack.append((node, True))
            for child in reversed(list(node)):
                # hp:t may contain inline character elements and tail text.
                if child.tail and node.tag == "{" + HP + "}t":
                    stack.append((child.tail, False))
                stack.append((child, False))
    return "".join(paragraphs).strip("\n"), binaries, {"section_count": len(sections), "archive_entry_count": entry_count, "xml_node_count": budget.nodes}


def inspect_hangul(filename: str, data: bytes, *, include_images=False) -> dict:
    """Return safe metadata and PRIVATE text for a second content/DLP check.

    REVIEW/BLOCK always discard partial extraction. Findings never interpolate
    names, document text, XML attributes or exception messages supplied by a file.
    """
    suffix = PurePosixPath(str(filename).replace("\\", "/")).suffix.casefold()
    fmt = "hwpx" if suffix == ".hwpx" else "hwp"
    budget = _Budget(max_expanded=MAX_EXPANDED_BYTES)
    try:
        _need(suffix in {".hwp", ".hwpx"}, "FORMAT_MISMATCH", "BLOCK")
        _need(isinstance(data, bytes) and 0 < len(data) <= MAX_FILE_BYTES, "INPUT_LIMIT")
        images = [] if include_images and fmt == "hwp" else None
        text, binaries, details = _hwpx(data, budget) if fmt == "hwpx" else _hwp(data, budget, images)
        _need(bool(text.strip()), "NO_TEXT")
        _need(len(text) <= MAX_TEXT_CHARS, "TEXT_LIMIT")
        details.update({"extracted_characters": len(text), "expanded_bytes": budget.expanded,
                        "omitted_binary_count": binaries if images is None else sum(data is None for _, data in images)})
        codes = ["BINARY_OMITTED"] if binaries and images is None else []
        if details.get("mail_links_require_review"):
            codes.append("MAIL_LINK_REVIEW")
        result = _result(fmt, "EXTRACTED", text=text, codes=codes, details=details)
        result["incomplete"] = bool(details.get("mail_links_require_review"))
        if images:
            result["embedded_images"] = images
            result["limitations"] = [s for s in result["limitations"] if "이미지 속 글자" not in s]
            result["limitations"].append("삽입 그림은 별도로 정적 검사합니다. 페이지 배치·수식·글자 서식은 검사 범위 밖입니다.")
        return result
    except _Stop as exc:
        return _result(fmt, exc.status, codes=[exc.code])
    except (zipfile.BadZipFile, EOFError, OSError, ValueError, KeyError, IndexError, struct.error, OverflowError, RecursionError, NotImplementedError):
        return _result(fmt, "REVIEW", codes=["CONTAINER_INVALID"])
