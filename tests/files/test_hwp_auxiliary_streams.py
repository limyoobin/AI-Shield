"""Complete passive records are accepted without enabling custom document scripts."""
import struct
import zlib

import pytest

from ai_shield.files.document_package import PackageBudget, PackageHold
from ai_shield.files.hwp_security import _inflate
from ai_shield.files.hwp_storage import validate_hwp_auxiliary_streams


def auxiliary():
    template = "var Documents = XHwpDocuments;\r\nvar Document = Documents.Active_XHwpDocument;\r\n"
    return {
        "scripts/defaultjscript": struct.pack("<I", len(template)) + template.encode("utf-16le")
                                  + struct.pack("<IIII", 0, 0, 0, 0xffffffff),
        "scripts/jscriptversion": struct.pack("<Q", 1),
        "docoptions/_linkdoc": bytes(524),
    }


def check_streams(parts, compressed=False):
    if compressed:
        parts = {key: zlib.compress(value, wbits=-15) if key.startswith("scripts/") else value
                 for key, value in parts.items()}
    paths = {key: (key.split("/"), 2, 0, len(value)) for key, value in parts.items()}
    budget = PackageBudget()
    return validate_hwp_auxiliary_streams(paths, parts.__getitem__, compressed=compressed,
                                          inflate=lambda value: _inflate(value, budget))


@pytest.mark.parametrize("compressed", [True, False])
def test_default_auxiliary_records_require_complete_exact_contents(compressed):
    parts = auxiliary()
    assert check_streams(parts, compressed=compressed) == set(parts)
    assert check_streams({}, compressed=compressed) == set()


@pytest.mark.parametrize("key,replacement", [
    ("scripts/jscriptversion", struct.pack("<Q", 2)),
    ("scripts/defaultjscript", b""),
    ("scripts/defaultjscript", auxiliary()["scripts/defaultjscript"] + bytes(2)),
    ("scripts/defaultjscript", auxiliary()["scripts/defaultjscript"].replace(b"D\0o\0c\0", b"D\0o\0t\0", 1)),
    ("scripts/extra", b"routine"),
    ("vba/document", b"document"),
])
def test_custom_script_records_stay_blocked(key, replacement):
    parts = auxiliary()
    parts[key] = replacement
    with pytest.raises(PackageHold) as error:
        check_streams(parts, compressed=True)
    assert (error.value.code, error.value.status) == ("ACTIVE_CONTENT", "BLOCK")


def test_default_alias_without_version_stays_blocked():
    parts = auxiliary()
    del parts["scripts/jscriptversion"]
    with pytest.raises(PackageHold) as error:
        check_streams(parts)
    assert error.value.status == "BLOCK"


@pytest.mark.parametrize("link", [bytes(520), bytes(525), bytes(520) + b"\x01\x00\x00\x00"])
def test_link_record_must_be_empty_and_correct_length(link):
    parts = auxiliary()
    parts["docoptions/_linkdoc"] = link
    with pytest.raises(PackageHold) as error:
        check_streams(parts)
    assert (error.value.code, error.value.status) == ("EXTERNAL_REFERENCE", "REVIEW")
