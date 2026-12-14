"""Recognize fixed passive auxiliary records in a prevalidated HWP 5 container."""
import struct

from ai_shield.files.document_package import PackageHold

# The default JScript stream is a length-prefixed UTF-16LE string followed by
# three empty fields and the sentinel. Compare the complete record, including
# its framing, so additional script statements or event handlers stay blocked.
_DEFAULT_ALIASES = (
    "var Documents = XHwpDocuments;\r\n"
    "var Document = Documents.Active_XHwpDocument;\r\n"
)
_SCRIPT_RECORDS = {
    "scripts/defaultjscript": (struct.pack("<I", len(_DEFAULT_ALIASES))
                               + _DEFAULT_ALIASES.encode("utf-16le") + bytes(12) + b"\xff" * 4),
    "scripts/jscriptversion": struct.pack("<II", 1, 0),
}
_EMPTY_LINKDOC = bytes(524)


def validate_hwp_auxiliary_streams(paths, read, *, compressed, inflate):
    """Return stream keys validated by content; never interpret or execute JScript."""
    checked = set()
    script_keys = {key for key, (_, kind, _, _) in paths.items()
                   if kind == 2 and key.startswith(("scripts/", "vba/"))}
    if script_keys:
        if script_keys != _SCRIPT_RECORDS.keys():
            raise PackageHold("ACTIVE_CONTENT", "BLOCK")
        for key, expected in _SCRIPT_RECORDS.items():
            if not 0 < paths[key][3] <= 512:
                raise PackageHold("ACTIVE_CONTENT", "BLOCK")
            value = read(key)
            if compressed:
                try:
                    value = inflate(value)
                except PackageHold as exc:
                    if exc.code == "RESOURCE_LIMIT":
                        raise
                    raise PackageHold("ACTIVE_CONTENT", "BLOCK") from None
            if value != expected:
                raise PackageHold("ACTIVE_CONTENT", "BLOCK")
        checked.update(script_keys)

    link = "docoptions/_linkdoc"
    if link in paths:
        if paths[link][1] != 2 or paths[link][3] != len(_EMPTY_LINKDOC) or read(link) != _EMPTY_LINKDOC:
            raise PackageHold("EXTERNAL_REFERENCE")
        checked.add(link)
    return frozenset(checked)
