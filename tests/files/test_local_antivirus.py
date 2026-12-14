"""Deterministic protocol doubles; no live antivirus or malware is executed."""
import json
import socket
import struct

import pytest

from ai_shield.files import local_antivirus as av


class FakeSocket:
    def __init__(self, chunks=None, *, connect_error=None, send_error=None, recv_error=None):
        self.chunks = list(chunks if chunks is not None else [b"stream: OK\0", b""])
        self.connect_error, self.send_error, self.recv_error = connect_error, send_error, recv_error
        self.sent, self.timeouts, self.addresses = [], [], []
        self.closed = False

    def settimeout(self, timeout):
        assert 0 < timeout <= av.SCAN_TIMEOUT_SECONDS
        self.timeouts.append(timeout)

    def connect(self, address):
        self.addresses.append(address)
        if self.connect_error:
            raise self.connect_error

    def sendall(self, payload):
        if self.send_error:
            raise self.send_error
        self.sent.append(payload)

    def recv(self, size):
        if self.recv_error:
            raise self.recv_error
        value = self.chunks.pop(0) if self.chunks else b""
        if len(value) > size:
            self.chunks.insert(0, value[size:])
        return value[:size]

    def close(self):
        self.closed = True


def install(monkeypatch, fake):
    calls = []
    def factory(*args):
        calls.append(args)
        return fake
    monkeypatch.setattr(av.socket, "socket", factory)
    return calls


@pytest.mark.parametrize("enabled", [False, None, 0, 1, "yes"])
def test_default_or_nonboolean_enable_does_not_open_any_socket(monkeypatch, enabled):
    def prohibited(*args): raise AssertionError("network used while disabled")
    monkeypatch.setattr(av.socket, "socket", prohibited)
    result = av.scan_local_antivirus(b"synthetic private bytes", enabled=enabled)
    assert result["status"] == "NOT_RUN"


@pytest.mark.parametrize("allowed", [False, None, 0, 1, "yes"])
def test_enabled_without_explicit_tempfile_permission_never_connects(monkeypatch, allowed):
    def prohibited(*args): raise AssertionError("temporary-file use not approved")
    monkeypatch.setattr(av.socket, "socket", prohibited)
    result = av.scan_local_antivirus(b"synthetic", enabled=True, temporary_files_allowed=allowed)
    assert result["status"] == "NOT_RUN"
    assert result["reason_code"] == "TEMPORARY_FILES_PERMISSION_REQUIRED"


@pytest.mark.parametrize("data", [None, "text", bytearray(b"synthetic"), b"", b"x" * (av.MAX_FILE_BYTES + 1)],
                         ids=["none", "not_bytes", "mutable", "empty", "over_limit"])
def test_invalid_input_never_reaches_daemon(monkeypatch, data):
    def prohibited(*args): raise AssertionError("invalid input reached socket")
    monkeypatch.setattr(av.socket, "socket", prohibited)
    assert av.scan_local_antivirus(data, enabled=True, temporary_files_allowed=True)["status"] == "ERROR"


def test_exact_instream_framing_and_fixed_loopback(monkeypatch):
    fake = FakeSocket([b"str", b"eam: ", b"OK\0", b""])
    calls = install(monkeypatch, fake)
    monkeypatch.setenv("HTTP_PROXY", "https://never-contact.invalid")
    data = b"synthetic\0payload" * 10000
    result = av.scan_local_antivirus(data, enabled=True, temporary_files_allowed=True)
    assert result["status"] == "CLEAN"
    assert calls == [(socket.AF_INET, socket.SOCK_STREAM)]
    assert fake.addresses == [("127.0.0.1", 3310)]
    assert fake.sent[0] == b"zINSTREAM\0" and fake.sent[-1] == b"\0\0\0\0"
    recovered = []
    for packet in fake.sent[1:-1]:
        length = struct.unpack("!I", packet[:4])[0]
        assert 0 < length <= av.CHUNK_BYTES
        assert length == len(packet[4:])
        recovered.append(packet[4:])
    assert b"".join(recovered) == data
    assert fake.closed
    assert result["engine_uses_temporary_file"] is True
    assert result["signature_database_freshness"] == "NOT_VERIFIED"


def test_detected_response_does_not_echo_signature_or_source(monkeypatch):
    fake = FakeSocket([b"stream: PrivateSyntheticSignature978 FOUND\0", b""])
    install(monkeypatch, fake)
    result = av.scan_local_antivirus(b"private-original-contents938", enabled=True, temporary_files_allowed=True)
    assert result["status"] == "DETECTED"
    serialized = json.dumps(result)
    assert "PrivateSyntheticSignature978" not in serialized and "private-original-contents938" not in serialized
    assert fake.closed


@pytest.mark.parametrize("reply", [
    b"stream: OK", b"stream: OK\n", b"stream: OK\0junk", b"stream: OK\0stream: Other FOUND\0",
    b"1: stream: OK\0", b"private/file: OK\0", b"stream: OK\0\0", b"stream: OK \0", b"", b"\xff\0",
])
def test_partial_ambiguous_or_multiple_replies_are_not_clean(monkeypatch, reply):
    fake = FakeSocket([reply, b""])
    install(monkeypatch, fake)
    result = av.scan_local_antivirus(b"synthetic", enabled=True, temporary_files_allowed=True)
    assert result["status"] == "ERROR"
    assert result["reason_code"] == "LOCAL_AV_RESPONSE_INVALID"
    assert fake.closed


def test_engine_size_limit_error_is_held_without_echo(monkeypatch):
    install(monkeypatch, FakeSocket([b"INSTREAM size limit exceeded. ERROR\0", b""]))
    result = av.scan_local_antivirus(b"synthetic", enabled=True, temporary_files_allowed=True)
    assert result["status"] == "ERROR" and result["reason_code"] == "LOCAL_AV_ENGINE_ERROR"


def test_response_size_limit_stops_reader(monkeypatch):
    fake = FakeSocket([b"x" * (av.MAX_RESPONSE_BYTES + 2000), b""])
    install(monkeypatch, fake)
    result = av.scan_local_antivirus(b"synthetic", enabled=True, temporary_files_allowed=True)
    assert result["status"] == "ERROR" and result["reason_code"] == "LOCAL_AV_RESPONSE_LIMIT"
    assert fake.closed and fake.chunks


@pytest.mark.parametrize("stage,error,expected", [
    ("connect", ConnectionRefusedError("private path 111"), "UNAVAILABLE"),
    ("send", BrokenPipeError("private path 222"), "ERROR"),
    ("recv", ConnectionResetError("private path 333"), "ERROR"),
    ("recv", TimeoutError("private path 444"), "UNAVAILABLE"),
])
def test_failures_never_return_clean_or_private_details(monkeypatch, stage, error, expected):
    fake = FakeSocket(**{stage + "_error": error})
    install(monkeypatch, fake)
    result = av.scan_local_antivirus(b"synthetic", enabled=True, temporary_files_allowed=True)
    assert result["status"] == expected and "private path" not in json.dumps(result)
    assert fake.closed


def test_total_deadline_is_not_reset_per_chunk(monkeypatch):
    fake = FakeSocket()
    install(monkeypatch, fake)
    ticks = iter([0.0, 0.1, 2.0, 4.0, 5.5, 6.1])
    monkeypatch.setattr(av.time, "monotonic", lambda: next(ticks))
    result = av.scan_local_antivirus(b"x" * (av.CHUNK_BYTES * 4), enabled=True, temporary_files_allowed=True)
    assert result["status"] == "UNAVAILABLE" and result["reason_code"] == "LOCAL_AV_TIMEOUT"
    assert fake.closed and len(fake.sent) < 6


def test_timeout_after_ok_without_eof_is_not_clean(monkeypatch):
    fake = FakeSocket()
    install(monkeypatch, fake)
    replies = iter([b"stream: OK\0", TimeoutError()])
    def receive(size):
        value = next(replies)
        if isinstance(value, Exception): raise value
        return value
    fake.recv = receive
    result = av.scan_local_antivirus(b"synthetic", enabled=True, temporary_files_allowed=True)
    assert result["status"] == "UNAVAILABLE"
