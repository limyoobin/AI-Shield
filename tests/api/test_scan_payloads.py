"""Boundary cases for the local API, independent of web and OCR services."""

import base64

import pytest

from ai_shield.api import scan_payloads as payloads


def test_file_limit_checks_decoded_bytes_in_last_quartet(monkeypatch):
    monkeypatch.setattr(payloads, "MAX_FILE_BYTES", 4)

    def file(data):
        return {"filename": "note.txt", "content_base64": base64.b64encode(data).decode()}

    assert payloads.parse_file(file(b"abcd")) == ("note.txt", b"abcd")
    with pytest.raises(payloads.InvalidPayload) as error:
        payloads.parse_file(file(b"abcde"))
    assert (error.value.status, error.value.code) == (413, "file_too_large")


@pytest.mark.parametrize(
    "parser, payload, code",
    [
        (payloads.parse_file, {"filename": "note.txt", "content_base64": ""}, "empty_file"),
        (payloads.parse_file, {"filename": "a\x00.txt", "content_base64": "YQ=="}, "invalid_filename"),
        (payloads.parse_file, {"filename": "note.txt", "content_base64": "YQ==!"}, "invalid_base64"),
        (payloads.parse_paste, {"text": "message", "html": 42}, "invalid_text"),
        (payloads.parse_paste, {"text": "message", "policy": {}}, "unknown_fields"),
    ],
)
def test_invalid_payload_returns_only_a_reason_code(parser, payload, code):
    with pytest.raises(payloads.InvalidPayload) as error:
        parser(payload)
    assert error.value.status == 422
    assert str(error.value) == code


def test_empty_html_is_distinct_from_missing_html():
    assert payloads.parse_paste({"text": "ok"}) == ("ok", None)
    assert payloads.parse_paste({"text": "ok", "html": ""}) == ("ok", "")
