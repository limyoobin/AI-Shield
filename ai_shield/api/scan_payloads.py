"""Validate untrusted request data before passing it to the local scanner."""

from __future__ import annotations

import base64
import binascii

from ai_shield.shared import MAX_FILE_BYTES, MAX_HTML_CHARS, MAX_TEXT_CHARS


class InvalidPayload(ValueError):
    """Return a fixed reason code without including request content."""

    def __init__(self, code: str, status: int = 422):
        super().__init__(code)
        self.code = code
        self.status = status


def parse_file(payload: dict) -> tuple[str, bytes]:
    if payload.keys() - {"filename", "content_base64"}:
        raise InvalidPayload("unknown_fields")
    filename = payload.get("filename")
    if not isinstance(filename, str) or not 1 <= len(filename) <= 255 or "\x00" in filename:
        raise InvalidPayload("invalid_filename")

    encoded = payload.get("content_base64")
    if not isinstance(encoded, str):
        raise InvalidPayload("invalid_base64")
    # A padded quartet can represent one, two or three bytes. Check both sizes.
    if len(encoded) > 4 * ((MAX_FILE_BYTES + 2) // 3):
        raise InvalidPayload("file_too_large", 413)
    try:
        data = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise InvalidPayload("invalid_base64") from None
    if len(data) > MAX_FILE_BYTES:
        raise InvalidPayload("file_too_large", 413)
    if not data:
        raise InvalidPayload("empty_file")
    return filename, data


def parse_paste(payload: dict) -> tuple[str, str | None]:
    if payload.keys() - {"text", "html"}:
        raise InvalidPayload("unknown_fields")
    text, html = payload.get("text"), payload.get("html")
    if not isinstance(text, str) or (html is not None and not isinstance(html, str)):
        raise InvalidPayload("invalid_text")
    if len(text) > MAX_TEXT_CHARS or (html is not None and len(html) > MAX_HTML_CHARS):
        raise InvalidPayload("text_too_large", 413)
    return text, html
