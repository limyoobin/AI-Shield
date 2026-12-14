"""HWP 5 record-level compatibility checks using independently built form fragments."""
import struct

import pytest

from ai_shield.files.document_package import PackageBudget, PackageHold
from ai_shield.files.hwp_security import _records
from tests.files.hwp_fixtures import paragraph_record, record


def empty_cell(count=1, *, level=2, mask=0, shape_start=0, line_start=0):
    header = struct.pack("<IIHBBHHHI", count, mask, 0, 0, 0, 1, 0, 1, 0)
    return (record(66, header, level)
            + record(68, struct.pack("<II", shape_start, 3), level + 1)
            + record(69, struct.pack("<9I", line_start, 0, 100, 100, 75, 0, 0, 300, 0x60000), level + 1))


def test_empty_form_cells_preserve_boundaries_with_no_text_record():
    body = paragraph_record("서류 항목") + empty_cell() + empty_cell(0x80000001) + paragraph_record("다음 칸")
    assert _records(body, PackageBudget(), True) == ["서류 항목", "", "", "다음 칸"]


@pytest.mark.parametrize("cell", [
    empty_cell(count=2), empty_cell(mask=1), empty_cell(shape_start=1),
    empty_cell(line_start=1), empty_cell()[:-1], empty_cell() + record(67, b"X\0", 3),
])
def test_missing_or_extra_paragraph_text_is_not_an_empty_cell(cell):
    with pytest.raises(PackageHold) as caught:
        _records(cell, PackageBudget(), True)
    assert caught.value.code == "INVALID_RECORD"


def mapping(count):
    return record(17, struct.pack("<18i", count, *([0] * 17)))


def attachment(identifier=1, mode=0, extension="png"):
    return record(18, struct.pack("<HHH", 1 | mode << 4, identifier, len(extension))
                  + extension.encode("utf-16-le"), 1)


def test_id_mapping_and_binary_compression_are_distinct_fields():
    assert _records(mapping(0), PackageBudget(), False) == []
    modes = {}
    _records(mapping(3) + attachment(10, 0) + attachment(11, 1, "JPG") + attachment(12, 2),
             PackageBudget(), False, bin_modes=modes)
    assert modes == {"bindata/bin000a.png": 0, "bindata/bin000b.jpg": 1, "bindata/bin000c.png": 2}


@pytest.mark.parametrize("docinfo,code", [
    (mapping(1), "INVALID_RECORD"), (mapping(0) + attachment(), "INVALID_RECORD"),
    (mapping(2) + attachment() + attachment(extension="jpg"), "INVALID_RECORD"),
    (attachment(identifier=0), "INVALID_RECORD"), (attachment(mode=3), "UNSUPPORTED_FEATURE"),
    (attachment(extension="ole"), "EMBEDDED_OBJECT"), (record(18, b"\0\0", 1), "EXTERNAL_REFERENCE"),
    (record(18, b"\x02\x00\x01\x00", 1), "EMBEDDED_OBJECT"),
    (record(18, struct.pack("<3H", 1, 1, 3) + b"p\0", 1), "INVALID_RECORD"),
])
def test_ambiguous_or_non_image_binary_records_are_held(docinfo, code):
    with pytest.raises(PackageHold) as caught:
        _records(docinfo, PackageBudget(), False, bin_modes={})
    assert caught.value.code == code


def hyperlink(command, suffix=b"", flags=0xa800):
    payload = b"klh%" + struct.pack("<IBH", flags, 0, len(command)) + command.encode("utf-16-le")
    return record(71, payload + struct.pack("<I", 10) + suffix, 1)


@pytest.mark.parametrize("command", ["mailto:submit@example.org", "mailto:submit@example.org;2;0;0"])
@pytest.mark.parametrize("suffix", [b"", bytes(4)])
def test_mail_field_retains_only_review_reason_and_surrounding_text(command, suffix):
    links = hyperlink(command, suffix) * 2
    body = paragraph_record("공모전 안내") + links + paragraph_record("제출 확인")
    reasons = []
    assert _records(body, PackageBudget(), True, review_codes=reasons) == ["공모전 안내", "제출 확인"]
    assert reasons == ["EXTERNAL_REFERENCE"]
    with pytest.raises(PackageHold):
        _records(body, PackageBudget(), True)


@pytest.mark.parametrize("link", [
    hyperlink("https://example.org"), hyperlink("mailto:test@example.org?subject=sample"),
    hyperlink("mailto:one@example.org;2;0;1"), hyperlink("mailto:test@example.org", b"tail"),
    hyperlink("mailto:test@example.org", flags=4), hyperlink("mailto:test@example.org") + record(87, bytes(10), 2),
    hyperlink("mailto:test@example.org\x00"), record(71, b"klh%" + bytes(4), 1),
])
def test_other_link_fields_do_not_release_partial_text(link):
    with pytest.raises(PackageHold) as caught:
        _records(paragraph_record("첫 문단") + link, PackageBudget(), True, review_codes=[])
    assert caught.value.code == "EXTERNAL_REFERENCE"
