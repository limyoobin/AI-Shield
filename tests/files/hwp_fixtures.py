"""Independent synthetic format fixtures; no real/private document content.

The CFB writer builds FAT, miniFAT and directory records directly from the public
format. It does not import the production parser or use olefile's parser/writer.
These are structural test documents, not claims of Hancom renderer conformance.
"""
from __future__ import annotations

import io
import math
import struct
import zipfile
import zlib
from xml.sax.saxutils import escape

FREE, END, FAT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD


def record(tag: int, payload: bytes, level: int = 0, *, extended: bool = False) -> bytes:
    size = len(payload)
    if size >= 4095 or extended:
        return struct.pack("<II", tag | (level << 10) | (4095 << 20), size) + payload
    return struct.pack("<I", tag | (level << 10) | (size << 20)) + payload


def hwp_control(code: int, payload: bytes = b"control-data") -> bytes:
    return struct.pack("<H", code) + payload[:12].ljust(12, b"\0") + struct.pack("<H", code)


def paragraph_record(text: str | bytes, level: int = 0) -> bytes:
    payload = text.encode("utf-16-le") + b"\r\0" if isinstance(text, str) else text
    header = struct.pack("<IIHBBHHHI", len(payload) // 2, 0, 0, 0, 0, 1, 0, 1, 0)
    return record(66, header, level) + record(67, payload, level + 1)


def make_cfb(streams: dict[str, bytes]) -> bytes:
    """Minimal CFB v3 with proper mini streams, balanced sibling trees and FAT."""
    names = {()}
    for name in streams:
        parts = tuple(name.split("/"))
        for end in range(1, len(parts) + 1):
            names.add(parts[:end])
    paths = [()] + sorted(names - {()}, key=lambda p: (len(p), p))
    ids = {path: i for i, path in enumerate(paths)}
    nodes = [{"name": path[-1] if path else "Root Entry", "kind": 5 if not path else 2 if "/".join(path) in streams else 1,
              "left": FREE, "right": FREE, "child": FREE, "start": END, "size": 0} for path in paths]

    def siblings(children):
        if not children:
            return FREE
        middle = len(children) // 2
        sid = children[middle]
        nodes[sid]["left"] = siblings(children[:middle])
        nodes[sid]["right"] = siblings(children[middle + 1:])
        return sid
    for path in paths:
        children = [ids[p] for p in paths if p and p[:-1] == path]
        children.sort(key=lambda sid: (len(nodes[sid]["name"]), nodes[sid]["name"].upper()))
        nodes[ids[path]]["child"] = siblings(children)

    mini_data, mini_fat, regular = bytearray(), [], []
    for name, raw in streams.items():
        node = nodes[ids[tuple(name.split("/"))]]
        node["size"] = len(raw)
        if not raw:
            continue
        if len(raw) < 4096:
            first = len(mini_fat)
            count = math.ceil(len(raw) / 64)
            node["start"] = first
            mini_fat.extend([first + i + 1 for i in range(count - 1)] + [END])
            mini_data.extend(raw.ljust(count * 64, b"\0"))
        else:
            regular.append((node, raw))

    sectors, fat_links = [], []
    def allocate(raw):
        if not raw:
            return END
        first = len(sectors)
        count = math.ceil(len(raw) / 512)
        for i in range(count):
            sectors.append(raw[i * 512:(i + 1) * 512].ljust(512, b"\0"))
            fat_links.append(first + i + 1 if i + 1 < count else END)
        return first

    directory_count = math.ceil(len(nodes) / 4)
    first_dir = allocate(b"\0" * (directory_count * 512))
    minifat_bytes = b"".join(struct.pack("<I", x) for x in mini_fat)
    if minifat_bytes:
        minifat_bytes = minifat_bytes.ljust(math.ceil(len(minifat_bytes) / 512) * 512, b"\xff")
    first_mini = allocate(minifat_bytes)
    nodes[0]["start"] = allocate(bytes(mini_data))
    nodes[0]["size"] = len(mini_data)
    for node, raw in regular:
        node["start"] = allocate(raw)

    directory = bytearray(directory_count * 512)
    for i, node in enumerate(nodes):
        raw = bytearray(128)
        encoded = node["name"].encode("utf-16-le") + b"\0\0"
        if len(encoded) > 64:
            raise ValueError("fixture directory name too long")
        raw[:len(encoded)] = encoded
        struct.pack_into("<HBBIII", raw, 64, len(encoded), node["kind"], 1,
                         node["left"], node["right"], node["child"])
        struct.pack_into("<IQ", raw, 116, node["start"], node["size"])
        directory[i * 128:(i + 1) * 128] = raw
    for i in range(directory_count):
        sectors[i] = bytes(directory[i * 512:(i + 1) * 512])

    fat_count = 1
    while math.ceil((len(sectors) + fat_count) / 128) > fat_count:
        fat_count += 1
    if fat_count > 109:
        raise ValueError("fixture requires DIFAT; intentionally unsupported writer")
    fat_ids = list(range(len(sectors), len(sectors) + fat_count))
    fat_links.extend([FAT] * fat_count)
    fat_links.extend([FREE] * (fat_count * 128 - len(fat_links)))
    fat_bytes = struct.pack("<" + "I" * len(fat_links), *fat_links)
    for i in range(fat_count):
        sectors.append(fat_bytes[i * 512:(i + 1) * 512])
    header = bytearray(512)
    header[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
    struct.pack_into("<5H", header, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<9I", header, 40, 0, fat_count, first_dir, 0, 4096,
                     first_mini, len(minifat_bytes) // 512, END, 0)
    struct.pack_into("<109I", header, 76, *(fat_ids + [FREE] * (109 - fat_count)))
    return bytes(header) + b"".join(sectors)


def make_hwp(paragraphs=None, *, compressed=True, flags=0, version=0x05000300,
             sections=None, extra_streams=None, section_bytes=None, docinfo_bytes=None):
    paragraphs = ["문서의 첫 번째 문장입니다.", "검토할 두 번째 문단입니다."] if paragraphs is None else paragraphs
    sections = [paragraphs] if sections is None else sections
    header = bytearray(256)
    header[:32] = b"HWP Document File".ljust(32, b"\0")
    struct.pack_into("<II", header, 32, version, flags | int(compressed))
    def encode(raw):
        if not compressed:
            return raw
        compressor = zlib.compressobj(wbits=-15)
        return compressor.compress(raw) + compressor.flush()
    docinfo = record(16, struct.pack("<7H3I", len(sections), 1, 1, 1, 1, 1, 1, 0, 0, 0)) if docinfo_bytes is None else docinfo_bytes
    streams = {"FileHeader": bytes(header), "DocInfo": encode(docinfo)}
    for index, values in enumerate(sections):
        content = b"".join(paragraph_record(value) for value in values)
        if section_bytes is not None and index == 0:
            content = section_bytes
        streams[f"BodyText/Section{index}"] = encode(content)
    streams.update(extra_streams or {})
    return make_cfb(streams)


def make_hwpx(paragraphs=None, *, sections=None, extra_entries=None, replacements=None,
              spine_order=None, compression=zipfile.ZIP_DEFLATED):
    paragraphs = ["문서의 첫 번째 문장입니다.", "검토할 두 번째 문단입니다."] if paragraphs is None else paragraphs
    sections = [paragraphs] if sections is None else sections
    order = list(range(len(sections))) if spine_order is None else spine_order
    hp = "http://www.hancom.co.kr/hwpml/2011/paragraph"
    hs = "http://www.hancom.co.kr/hwpml/2011/section"
    opf = "http://www.idpf.org/2007/opf"
    manifest = '<opf:item id="header" href="Contents/header.xml" media-type="application/xml"/>'
    manifest += "".join(f'<opf:item id="section{i}" href="Contents/section{i}.xml" media-type="application/xml"/>' for i in range(len(sections)))
    spine = '<opf:itemref idref="header"/>' + "".join(f'<opf:itemref idref="section{i}"/>' for i in order)
    entries = {
        "mimetype": b"application/hwp+zip",
        "version.xml": b'<hv:HCFVersion xmlns:hv="http://www.hancom.co.kr/hwpml/2011/version" major="5" minor="0"/>',
        "META-INF/container.xml": b'<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="Contents/content.hpf" media-type="application/hwpml-package+xml"/></rootfiles></container>',
        "Contents/header.xml": b'<hh:head xmlns:hh="http://www.hancom.co.kr/hwpml/2011/head"/>',
        "Contents/content.hpf": f'<opf:package xmlns:opf="{opf}"><opf:metadata/><opf:manifest>{manifest}</opf:manifest><opf:spine>{spine}</opf:spine></opf:package>'.encode(),
    }
    for index, values in enumerate(sections):
        body = "".join(f'<hp:p id="{i}"><hp:run><hp:t>{escape(value)}</hp:t></hp:run></hp:p>' for i, value in enumerate(values))
        entries[f"Contents/section{index}.xml"] = f'<hs:sec xmlns:hs="{hs}" xmlns:hp="{hp}">{body}</hs:sec>'.encode()
    entries.update(extra_entries or {})
    entries.update(replacements or {})
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w", compression=compression) as archive:
        for name, raw in entries.items():
            info = zipfile.ZipInfo(name)
            # ZipInfo normally normalizes backslashes on Windows. Hostile path
            # fixtures need the exact archive bytes, not a repaired filename.
            info.filename = info.orig_filename = name
            info.compress_type = compression
            archive.writestr(info, raw)
    return result.getvalue()
