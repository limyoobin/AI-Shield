"""Independent synthetic compatibility/hostile-container regression cases."""
import io
import json
import stat
import struct
import warnings
import zipfile
import zlib

import pytest

from ai_shield.files import hwp_security as hwp
from tests.files.hwp_fixtures import hwp_control, make_hwp, make_hwpx, paragraph_record, record


def assert_held(result, code=None, status=None):
    assert result["status"] in {"REVIEW", "BLOCK"}
    assert result["text"] is None
    assert result["details"]["original_file_available"] is False
    assert result["findings"]
    if code:
        assert "HWP_" + code in result["reason_codes"]
    if status:
        assert result["status"] == status


def rewrite_zip(data, mutate=None, extra=None):
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            raw = src.read(info)
            if mutate:
                info, raw = mutate(info, raw)
            dst.writestr(info, raw)
        for info, raw in extra or []:
            dst.writestr(info, raw)
    return out.getvalue()


@pytest.mark.parametrize("compressed", [False, True])
def test_hwp_reads_full_paragraphs_sections_and_unicode(compressed):
    result = hwp.inspect_hangul("공유 문서.hwp", make_hwp(sections=[["첫 문단 😀", "다음 문단"], ["둘째 구역 끝"]], compressed=compressed))
    assert result["status"] == "EXTRACTED"
    assert result["text"] == "첫 문단 😀\n다음 문단\n둘째 구역 끝"
    assert result["details"]["section_count"] == 2
    assert result["details"]["compressed"] is compressed
    assert result["details"]["original_file_available"] is False
    assert not any(isinstance(v, bytes) for v in result.values())


def test_hwp_uses_body_not_preview_and_includes_nested_paragraphs():
    body = paragraph_record("본문") + record(71, b"head", 1) + record(72, b"\0" * 6, 2)
    body += paragraph_record("머리말", 3) + record(77, b"\0" * 22, 1) + paragraph_record("표 안 문장", 3)
    result = hwp.inspect_hangul("a.hwp", make_hwp(section_bytes=body, extra_streams={"PrvText": "잘못된 미리보기".encode("utf-16-le")}))
    assert result["status"] == "EXTRACTED"
    assert result["text"] == "본문\n머리말\n표 안 문장"


def test_hwp_control_payload_not_read_as_text():
    payload = "앞".encode("utf-16-le") + hwp_control(9, "숨겨진내용".encode("utf-16-le"))
    payload += "뒤".encode("utf-16-le") + hwp_control(11) + "끝".encode("utf-16-le") + b"\r\0"
    result = hwp.inspect_hangul("a.hwp", make_hwp(section_bytes=paragraph_record(payload)))
    assert result["text"] == "앞\t뒤끝"


def test_hwp_extended_record_size_and_regular_fat_stream():
    text = "가나다라마바사아자차카타파하" * 200
    result = hwp.inspect_hangul("a.hwp", make_hwp([text], compressed=False))
    assert result["status"] == "EXTRACTED"
    assert result["text"] == text


@pytest.mark.parametrize("bit", [1, 2, 4, 8, 10, 13])
def test_hwp_protected_flags_fail_closed(bit):
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(flags=1 << bit)), "PROTECTED_DOCUMENT")


@pytest.mark.parametrize("bit", [5, 6, 7, 9, 14, 16, 18, 31])
def test_hwp_unsupported_flags_hold(bit):
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(flags=1 << bit)), "UNSUPPORTED_FEATURE")


@pytest.mark.parametrize("bit", [11, 12, 15, 17])
def test_hwp_nonprotective_known_flags_allow_text(bit):
    assert hwp.inspect_hangul("a.hwp", make_hwp(flags=1 << bit))["status"] == "EXTRACTED"


def test_hwp_scripts_and_linkdoc_hold():
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(flags=8)), "ACTIVE_CONTENT", "BLOCK")
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(extra_streams={"Scripts/DefaultJScript": b"alert(1)"})), "ACTIVE_CONTENT", "BLOCK")
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(extra_streams={"DocOptions/_LinkDoc": b"file://secret"})), "EXTERNAL_REFERENCE")


def test_hwp_linked_binary_and_ole_records_hold():
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(docinfo_bytes=record(18, b"\0\0", 1))), "EXTERNAL_REFERENCE")
    body = paragraph_record("내용") + record(84, b"\0" * 26, 2)
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(section_bytes=body)), "EMBEDDED_OBJECT")


@pytest.mark.parametrize("raw", [b"HWP Document File V3.00\x1a" + b"\0" * 256, make_hwp(version=0x06000000)])
def test_hwp_unsupported_versions(raw):
    assert_held(hwp.inspect_hangul("a.hwp", raw), "UNSUPPORTED_VERSION")


@pytest.mark.parametrize("payload", [b"x", b"\t\0", b"\t\0" + b"\0" * 14, b"\0\0", b"\x00\xd8\r\0"])
def test_malformed_utf16_controls_never_return_partial_text(payload):
    body = paragraph_record("앞부분") + paragraph_record(payload)
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(section_bytes=body)), "INVALID_RECORD")


@pytest.mark.parametrize("body", [b"\x01", struct.pack("<I", 67 | (4095 << 20)), record(67, b"\r\0", 1), paragraph_record("처음") + struct.pack("<I", 66 | (200 << 20))])
def test_malformed_records_hold(body):
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(section_bytes=body)), "INVALID_RECORD")


def test_missing_declared_paragraph_and_corrupt_compression_hold():
    body = paragraph_record("첫 문단") + record(66, struct.pack("<I", 20) + b"\0" * 18)
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(section_bytes=body)), "INVALID_RECORD")
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(extra_streams={"BodyText/Section0": b"invalid raw deflate"})), "INVALID_RECORD")


def test_cfb_fat_cycle_and_minifat_cycle_hold():
    original = make_hwp()
    raw = bytearray(original)
    fat_sid, dir_sid = struct.unpack_from("<I", raw, 76)[0], struct.unpack_from("<I", raw, 48)[0]
    struct.pack_into("<I", raw, (fat_sid + 1) * 512 + dir_sid * 4, dir_sid)
    assert_held(hwp.inspect_hangul("a.hwp", bytes(raw)), "CONTAINER_INVALID")
    raw = bytearray(original)
    mini_sid = struct.unpack_from("<I", raw, 60)[0]
    struct.pack_into("<I", raw, (mini_sid + 1) * 512, 0)
    assert_held(hwp.inspect_hangul("a.hwp", bytes(raw)), "CONTAINER_INVALID")


def test_cfb_directory_cycle_crosslink_and_oversize_hold():
    for mutation in ("cycle", "size", "crosslink"):
        raw = bytearray(make_hwp())
        dir_offset = (struct.unpack_from("<I", raw, 48)[0] + 1) * 512
        # Directory entry 1 is BodyText storage; entry 2 is DocInfo.
        if mutation == "cycle":
            struct.pack_into("<I", raw, dir_offset + 128 + 68, 1)
        elif mutation == "size":
            struct.pack_into("<Q", raw, dir_offset + 2 * 128 + 120, 1 << 40)
        else:
            # Root mini stream occupies normal sectors; alias its start as directory.
            struct.pack_into("<I", raw, dir_offset + 116, 0)
        assert_held(hwp.inspect_hangul("a.hwp", bytes(raw)))


def test_cfb_duplicate_case_names_hold():
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(extra_streams={"FILEHEADER": b"bad"})), "UNSAFE_ARCHIVE_PATH")


def test_hwp_section_gap_hold():
    raw = make_hwp(extra_streams={"BodyText/Section2": b"bad"})
    assert_held(hwp.inspect_hangul("a.hwp", raw), "CONTAINER_INVALID")


def test_hwpx_uses_manifest_spine_order():
    result = hwp.inspect_hangul("a.hwpx", make_hwpx(sections=[["첫 구역"], ["둘째 구역"]], spine_order=[1, 0]))
    assert result["status"] == "EXTRACTED"
    assert result["text"] == "둘째 구역\n첫 구역"


def test_hwpx_nested_table_header_and_inline_tail_extracted_once():
    xml = f'<hs:sec xmlns:hs="{hwp.HS}" xmlns:hp="{hwp.HP}"><hp:p><hp:run><hp:t>앞<hp:tab/>중간<hp:lineBreak/>끝</hp:t><hp:tbl><hp:tr><hp:tc><hp:subList><hp:p><hp:run><hp:t>표 안</hp:t></hp:run></hp:p></hp:subList></hp:tc></hp:tr></hp:tbl><hp:header><hp:p><hp:run><hp:t>머리말</hp:t></hp:run></hp:p></hp:header></hp:run></hp:p></hs:sec>'
    result = hwp.inspect_hangul("a.hwpx", make_hwpx(replacements={"Contents/section0.xml": xml.encode()}))
    assert result["status"] == "EXTRACTED"
    assert result["text"] == "앞\t중간\n끝\n표 안\n머리말"


@pytest.mark.parametrize("name", ["../escape.xml", "/absolute.xml", "C:/a.xml", "Contents\\bad.xml", "Contents//bad.xml", "Contents/%2e%2e/bad.xml", "Contents/./x.xml"])
def test_hwpx_unsafe_paths_block(name):
    assert_held(hwp.inspect_hangul("a.hwpx", make_hwpx(extra_entries={name: b"x"})), "UNSAFE_ARCHIVE_PATH", "BLOCK")


def test_hwpx_case_duplicate_and_symlink_block():
    assert_held(hwp.inspect_hangul("a.hwpx", make_hwpx(extra_entries={"CONTENTS/SECTION0.XML": b"<x/>"})), "UNSAFE_ARCHIVE_PATH", "BLOCK")
    symlink = zipfile.ZipInfo("BinData/link.png")
    symlink.create_system = 3
    symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
    raw = rewrite_zip(make_hwpx(), extra=[(symlink, b"../../private")])
    assert_held(hwp.inspect_hangul("a.hwpx", raw), "UNSAFE_ARCHIVE_PATH", "BLOCK")


def test_hwpx_exact_duplicate_blocks():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        raw = rewrite_zip(make_hwpx(), extra=[("Contents/section0.xml", b"<x/>")])
    assert_held(hwp.inspect_hangul("a.hwpx", raw), "UNSAFE_ARCHIVE_PATH", "BLOCK")


@pytest.mark.parametrize("xml", [b'<!DOCTYPE x [<!ENTITY secret SYSTEM "file:///private">]><x>&secret;</x>', b'<!DOCTYPE x><x/>'])
def test_xml_dtd_and_entities_block(xml):
    assert_held(hwp.inspect_hangul("a.hwpx", make_hwpx(replacements={"Contents/section0.xml": xml})), "UNSAFE_XML", "BLOCK")


@pytest.mark.parametrize("xml,code,status", [
    (b'<x href="https://example.com/private"/>', "EXTERNAL_REFERENCE", "REVIEW"),
    (b'<x src="file:///private"/>', "EXTERNAL_REFERENCE", "REVIEW"),
    (b'<x><script>something</script></x>', "ACTIVE_CONTENT", "BLOCK"),
    (b'<x><ole/></x>', "EMBEDDED_OBJECT", "REVIEW"),
    (b'<x><encryptedData/></x>', "PROTECTED_DOCUMENT", "REVIEW"),
    (b'<x onclick="run()"/>', "ACTIVE_CONTENT", "BLOCK"),
])
def test_xml_active_external_and_opaque_content_hold(xml, code, status):
    assert_held(hwp.inspect_hangul("a.hwpx", make_hwpx(extra_entries={"settings.xml": xml})), code, status)


@pytest.mark.parametrize("name,code", [("Scripts/code.js", "ACTIVE_CONTENT"), ("BinData/object.ole", "EMBEDDED_OBJECT"), ("META-INF/encryption.xml", "PROTECTED_DOCUMENT")])
def test_hwpx_embedded_scripts_ole_and_protection_hold(name, code):
    assert_held(hwp.inspect_hangul("a.hwpx", make_hwpx(extra_entries={name: b"<x/>"})), code)


@pytest.mark.parametrize("extension,maker", [("hwp", make_hwp), ("hwpx", make_hwpx)])
def test_binary_images_are_explicitly_omitted_not_approved(extension, maker):
    kwargs = {"extra_streams" if extension == "hwp" else "extra_entries": {"BinData/BIN0001.png": b"opaque image contents"}}
    result = hwp.inspect_hangul("a." + extension, maker(["본문"], **kwargs))
    assert result["status"] == "EXTRACTED"
    assert result["text"] == "본문"
    assert "HWP_BINARY_OMITTED" in result["reason_codes"]
    assert result["details"]["omitted_binary_count"] == 1
    assert result["details"]["original_file_available"] is False


def test_zip_ratio_depth_and_total_expansion_limits(monkeypatch):
    assert_held(hwp.inspect_hangul("a.hwpx", make_hwpx(extra_entries={"padding.xml": b"<x>" + b"a" * 300_000 + b"</x>"})), "RESOURCE_LIMIT")
    nested = b"<x>" * 80 + b"</x>" * 80
    assert_held(hwp.inspect_hangul("a.hwpx", make_hwpx(extra_entries={"deep.xml": nested})), "RESOURCE_LIMIT")
    monkeypatch.setattr(hwp, "MAX_EXPANDED_BYTES", 900)
    assert_held(hwp.inspect_hangul("a.hwpx", make_hwpx()), "RESOURCE_LIMIT")


def test_compressed_hwp_expansion_is_bounded(monkeypatch):
    monkeypatch.setattr(hwp, "MAX_MEMBER_BYTES", 5000)
    # CFB streams stay small, while raw DEFLATE output crosses the cap.
    assert_held(hwp.inspect_hangul("a.hwp", make_hwp(["문자" * 5000])), "RESOURCE_LIMIT")


@pytest.mark.parametrize("filename,data", [("a.hwp", make_hwpx()), ("a.hwpx", make_hwp()), ("a.hwpx", make_hwpx(replacements={"mimetype": b"application/zip"})), ("a.hwp", b"MZfake")])
def test_format_mismatch_blocks(filename, data):
    assert_held(hwp.inspect_hangul(filename, data), "FORMAT_MISMATCH", "BLOCK")


def test_zip_crc_truncation_and_unsupported_compression_hold():
    raw = bytearray(make_hwpx(compression=zipfile.ZIP_STORED))
    position = raw.index(b"application/hwp+zip")
    raw[position] ^= 1
    assert_held(hwp.inspect_hangul("a.hwpx", bytes(raw)))
    assert_held(hwp.inspect_hangul("a.hwpx", make_hwpx()[:-20]))
    assert_held(hwp.inspect_hangul("a.hwpx", make_hwpx(compression=zipfile.ZIP_BZIP2)), "UNSUPPORTED_FEATURE")


def test_zip_encryption_flag_hold():
    raw = bytearray(make_hwpx())
    offset = raw.index(b"PK\x01\x02")
    flags = struct.unpack_from("<H", raw, offset + 8)[0]
    struct.pack_into("<H", raw, offset + 8, flags | 1)
    assert_held(hwp.inspect_hangul("a.hwpx", bytes(raw)), "PROTECTED_DOCUMENT")


def test_zip_declared_size_cannot_hide_uninspected_deflate_tail():
    base = make_hwpx(["본문"])
    with zipfile.ZipFile(io.BytesIO(base)) as archive:
        xml = archive.read("Contents/section0.xml")
    raw = bytearray(make_hwpx(replacements={"Contents/section0.xml": xml + b"UNINSPECTED_TAIL"}))
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        info = archive.getinfo("Contents/section0.xml")
    # Forge both headers and CRC so ZipExtFile would expose only the valid prefix.
    struct.pack_into("<I", raw, info.header_offset + 14, zlib.crc32(xml))
    struct.pack_into("<I", raw, info.header_offset + 22, len(xml))
    position = 0
    while True:
        position = raw.index(b"PK\x01\x02", position)
        name_len = struct.unpack_from("<H", raw, position + 28)[0]
        name = raw[position + 46:position + 46 + name_len]
        if name == b"Contents/section0.xml":
            struct.pack_into("<I", raw, position + 16, zlib.crc32(xml))
            struct.pack_into("<I", raw, position + 24, len(xml))
            break
        position += 4
    assert_held(hwp.inspect_hangul("a.hwpx", bytes(raw)), "CONTAINER_INVALID")


@pytest.mark.parametrize("extension,maker", [("hwp", make_hwp), ("hwpx", make_hwpx)])
def test_text_limit_and_empty_text_hold(extension, maker, monkeypatch):
    assert_held(hwp.inspect_hangul("a." + extension, maker([""])), "NO_TEXT")
    monkeypatch.setattr(hwp, "MAX_TEXT_CHARS", 10)
    assert_held(hwp.inspect_hangul("a." + extension, maker(["a" * 100])), "TEXT_LIMIT")


def test_findings_and_failure_metadata_never_include_document_secrets():
    secret = "PRIVATE_TEST_CANARY_2399"
    raw = make_hwpx([secret], extra_entries={"settings.xml": f'<x href="file:///{secret}"/>'.encode()})
    result = hwp.inspect_hangul(secret + ".hwpx", raw)
    assert_held(result)
    assert secret not in json.dumps(result, ensure_ascii=False)
    assert all(item["evidence"] == "[REDACTED]" for item in result["findings"])


def test_hwpx_unreferenced_or_duplicate_sections_and_wrong_namespace_hold():
    result = hwp.inspect_hangul("a.hwpx", make_hwpx(sections=[["a"], ["b"]], spine_order=[0]))
    assert_held(result, "INVALID_XML")
    assert_held(hwp.inspect_hangul("a.hwpx", make_hwpx(spine_order=[0, 0])), "INVALID_XML")
    assert_held(hwp.inspect_hangul("a.hwpx", make_hwpx(replacements={"Contents/section0.xml": b"<sec><p><t>fake</t></p></sec>"})), "INVALID_XML")


def packaged_hwpx(rootfiles, *, opf_uri="http://www.idpf.org/2007/opf/", include_preview=True):
    body = make_hwpx(["검사할 본문"])
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        package = archive.read("Contents/content.hpf").replace(b"http://www.idpf.org/2007/opf", opf_uri.encode())
    entries = {
        "META-INF/container.rdf": b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/>',
    }
    if include_preview:
        entries["Preview/PrvText.txt"] = b"preview text only"
    roots = "".join(f'<rootfile full-path="{path}" media-type="{media}"/>' for path, media in rootfiles)
    index = f'<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles>{roots}</rootfiles></container>'
    return make_hwpx(["검사할 본문"], extra_entries=entries,
                     replacements={"META-INF/container.xml": index.encode(), "Contents/content.hpf": package})


_ROOTFILES = [("Contents/content.hpf", "application/hwpml-package+xml"),
              ("Preview/PrvText.txt", "text/plain"), ("META-INF/container.rdf", "application/rdf+xml")]


def test_hwpx_three_rootfiles_and_opf_slash_read_only_authoritative_body():
    result = hwp.inspect_hangul("document.hwpx", packaged_hwpx(_ROOTFILES))
    assert result["status"] == "EXTRACTED"
    assert result["text"] == "검사할 본문"


@pytest.mark.parametrize("rootfiles,include_preview", [
    (_ROOTFILES * 2, True),
    (_ROOTFILES[1:], True),
    (_ROOTFILES, False),
    ([_ROOTFILES[0], ("Preview/PrvText.txt", "application/hwpml-package+xml")], True),
    ([_ROOTFILES[0], ("Contents/header.xml", "application/xml")], True),
])
def test_hwpx_ambiguous_missing_or_unsupported_rootfiles_still_hold(rootfiles, include_preview):
    raw = packaged_hwpx(rootfiles, include_preview=include_preview)
    assert_held(hwp.inspect_hangul("document.hwpx", raw), "PACKAGE_INDEX")


def test_hwpx_unknown_opf_namespace_still_holds():
    raw = packaged_hwpx(_ROOTFILES, opf_uri="urn:unrecognized-package-format")
    assert_held(hwp.inspect_hangul("document.hwpx", raw), "INVALID_XML")


def test_plaintext_url_is_read_without_fetching(monkeypatch):
    import socket
    def forbidden(*args, **kwargs):
        raise AssertionError("file inspection must not access network")
    monkeypatch.setattr(socket, "socket", forbidden)
    result = hwp.inspect_hangul("a.hwpx", make_hwpx(["참고 https://example.com/document"]))
    assert result["status"] == "EXTRACTED"
    assert result["text"] == "참고 https://example.com/document"
