"""Bounded ZIP and XML primitives shared by the local HWPX and DOCX readers."""
import io
import stat
import struct
import unicodedata
import zipfile
import zlib
from urllib.parse import unquote

from ai_shield.shared import MAX_FILE_BYTES, MAX_TEXT_CHARS

MAX_EXPANDED_BYTES = 16 * 1024 * 1024
MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 2048
MAX_XML_NODES = 100_000
MAX_DEPTH = 64
MAX_RATIO = 250


class PackageHold(Exception):
    def __init__(self, code: str, status: str = "REVIEW"):
        self.code, self.status = code, status


def check(condition: bool, code: str = "CONTAINER_INVALID", status: str = "REVIEW"):
    if not condition:
        raise PackageHold(code, status)


class PackageBudget:
    def __init__(self, max_expanded=MAX_EXPANDED_BYTES):
        self.max_expanded = max_expanded
        self.expanded = self.records = self.nodes = self.chars = 0

    def expand(self, count: int):
        self.expanded += count
        check(self.expanded <= self.max_expanded, "RESOURCE_LIMIT")

    def text(self, value: str):
        self.chars += len(value)
        check(self.chars <= MAX_TEXT_CHARS, "TEXT_LIMIT")


def safe_part_name(name: str) -> str:
    check(bool(name) and len(name) <= 256 and "\\" not in name and not name.startswith("/"), "UNSAFE_ARCHIVE_PATH", "BLOCK")
    check(not any(ord(c) < 32 for c in name) and ":" not in name and "\x7f" not in name, "UNSAFE_ARCHIVE_PATH", "BLOCK")
    parts = name.rstrip("/").split("/")
    check(all(part and part not in {".", ".."} and part == part.strip() for part in parts), "UNSAFE_ARCHIVE_PATH", "BLOCK")
    decoded = unquote(name)
    check(decoded == name, "UNSAFE_ARCHIVE_PATH", "BLOCK")
    return unicodedata.normalize("NFC", name).casefold().rstrip("/")


def read_document_xml(raw: bytes, budget: PackageBudget, inspect_node=None):
    try:
        from defusedxml import ElementTree as ET
        from defusedxml.common import DefusedXmlException
    except ImportError:
        raise PackageHold("PARSER_UNAVAILABLE") from None
    try:
        # Bounds are checked while parsing, not after a complete tree allocation.
        depth, root = 0, None
        for event, node in ET.iterparse(io.BytesIO(raw), events=("start", "end"), forbid_dtd=True, forbid_entities=True, forbid_external=True):
            if event == "start":
                depth += 1
                budget.nodes += 1
                check(depth <= MAX_DEPTH and budget.nodes <= MAX_XML_NODES, "RESOURCE_LIMIT")
                if root is None:
                    root = node
                if inspect_node is not None:
                    inspect_node(node)
            else:
                depth -= 1
        check(root is not None, "INVALID_XML")
        return root
    except DefusedXmlException:
        raise PackageHold("UNSAFE_XML", "BLOCK") from None
    except (ET.ParseError, UnicodeError, ValueError):
        raise PackageHold("INVALID_XML") from None


def _zip_member(data: bytes, info, directory_start: int, budget: PackageBudget):
    """Decode the entire member, without ZipExtFile's file_size truncation.

    Forged small uncompressed sizes must not turn a partial XML prefix into a
    complete inspected document. Local/central headers, true DEFLATE EOF, actual
    expanded length, CRC and optional data descriptor must all agree.
    """
    offset = info.header_offset
    check(0 <= offset and offset + 30 <= directory_start)
    fields = struct.unpack_from("<I5H3I2H", data, offset)
    signature, _, flags, method, _, _, crc, packed, unpacked, name_len, extra_len = fields
    check(signature == 0x04034B50 and flags == info.flag_bits and method == info.compress_type)
    check(not flags & ~(0x800 | 8 | 6), "UNSUPPORTED_FEATURE")
    start = offset + 30 + name_len + extra_len
    end = start + info.compress_size
    check(start <= end <= directory_start)
    raw_name = data[offset + 30:offset + 30 + name_len]
    try:
        name = raw_name.decode("utf-8" if flags & 0x800 else "cp437", "strict")
    except UnicodeError:
        raise PackageHold("UNSAFE_ARCHIVE_PATH", "BLOCK") from None
    check(name == info.orig_filename, "UNSAFE_ARCHIVE_PATH", "BLOCK")
    if flags & 8:
        check(crc in {0, info.CRC} and packed in {0, info.compress_size} and unpacked in {0, info.file_size})
        descriptor = end
        check(descriptor + 12 <= directory_start)
        if data[descriptor:descriptor + 4] == b"PK\x07\x08":
            descriptor += 4
        check(descriptor + 12 <= directory_start)
        check(struct.unpack_from("<3I", data, descriptor) == (info.CRC, info.compress_size, info.file_size))
        end = descriptor + 12
    else:
        check((crc, packed, unpacked) == (info.CRC, info.compress_size, info.file_size))
    compressed = data[start:start + info.compress_size]
    limit = min(MAX_MEMBER_BYTES, budget.max_expanded - budget.expanded)
    if method == zipfile.ZIP_STORED:
        check(len(compressed) <= limit, "RESOURCE_LIMIT")
        raw = compressed
    else:
        decoder = zlib.decompressobj(-15)
        try:
            raw = decoder.decompress(compressed, limit + 1)
        except zlib.error:
            raise PackageHold("CONTAINER_INVALID") from None
        check(len(raw) <= limit and not decoder.unconsumed_tail, "RESOURCE_LIMIT")
        check(decoder.eof and not decoder.unused_data)
    check(len(raw) == info.file_size and zlib.crc32(raw) == info.CRC)
    budget.expand(len(raw))
    return raw, (offset, end)


def _check_directory(data):
    # Bound the actual entry count before zipfile allocates its index. The
    # entry count claimed by the end record alone does not bound that allocation.
    footer = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    check(footer >= 0 and footer + 22 <= len(data))
    disk, central_disk, disk_count, count, length, start, comment = struct.unpack_from("<4H2IH", data, footer + 4)
    check(disk == central_disk == 0 and disk_count == count and start + length == footer
          and footer + 22 + comment == len(data))
    check(0 < count <= MAX_ENTRIES, "RESOURCE_LIMIT")
    cursor = start
    for _ in range(count):
        check(cursor + 46 <= footer and data[cursor:cursor + 4] == b"PK\x01\x02")
        name, extra, entry_comment = struct.unpack_from("<3H", data, cursor + 28)
        cursor += 46 + name + extra + entry_comment
    check(cursor == footer)
    return start


def read_document_zip(data: bytes, budget: PackageBudget, *, require_contiguous=False):
    check(data.startswith(b"PK\x03\x04"), "FORMAT_MISMATCH", "BLOCK")
    directory_start = _check_directory(data) if require_contiguous else None
    members, seen = {}, set()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        check(0 < len(entries) <= MAX_ENTRIES, "RESOURCE_LIMIT")
        ranges = []
        for info in entries:
            # On Windows zipfile normalizes backslashes; it also truncates NUL
            # names. Validate the unmodified central-directory name first.
            key = safe_part_name(info.orig_filename)
            check(info.filename == info.orig_filename, "UNSAFE_ARCHIVE_PATH", "BLOCK")
            check(key not in seen, "UNSAFE_ARCHIVE_PATH", "BLOCK")
            mode = info.external_attr >> 16
            check(not stat.S_ISLNK(mode) and (stat.S_IFMT(mode) in {0, stat.S_IFREG, stat.S_IFDIR}), "UNSAFE_ARCHIVE_PATH", "BLOCK")
            check(not info.flag_bits & (1 | 0x40 | 0x2000), "PROTECTED_DOCUMENT")
            check(info.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}, "UNSUPPORTED_FEATURE")
            check(info.file_size <= MAX_MEMBER_BYTES and info.compress_size <= MAX_FILE_BYTES, "RESOURCE_LIMIT")
            check(info.file_size <= max(64 * 1024, info.compress_size * MAX_RATIO), "RESOURCE_LIMIT")
            check(info.header_offset >= 0, "CONTAINER_INVALID")
            raw, member_range = _zip_member(data, info, archive.start_dir, budget)
            ranges.append(member_range)
            seen.add(key)
            if info.is_dir():
                check(not raw)
                continue
            members[key] = raw
        ranges.sort()
        check(all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:])))
        if require_contiguous:
            # Only accept the single, complete package represented by its index.
            check(ranges[0][0] == 0 and ranges[-1][1] == archive.start_dir == directory_start
                  and all(left[1] == right[0] for left, right in zip(ranges, ranges[1:])))
    return members, len(entries)
