"""Explicit optional ClamAV INSTREAM adapter; no client-created input files.

This client sends bytes ONLY to 127.0.0.1:3310 and never executes them. ClamD
itself spools INSTREAM input to a temporary file: this option is NOT covered by
the base application's memory-only processing promise. Its UI must disclose
that boundary before the user explicitly enables it. No daemon, signatures,
model or database is installed or downloaded by this module.

Protocol: https://docs.clamav.net/manual/Usage/ClamdProtocol.html
Daemon spooling: https://github.com/Cisco-Talos/clamav/blob/main/clamd/server-th.c
"""
from __future__ import annotations

import re
import socket
import struct
import time

from ai_shield.shared import MAX_FILE_BYTES

SCAN_TIMEOUT_SECONDS = 6.0
CHUNK_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 4096
ENGINE = "ClamAV (local)"
_MESSAGES = {
    "LOCAL_AV_DISABLED": "로컬 백신 검사는 선택하지 않아 수행하지 않았습니다.",
    "TEMPORARY_FILES_PERMISSION_REQUIRED": "ClamAV 엔진의 로컬 임시파일 사용을 허용하지 않아 백신 검사를 수행하지 않았습니다.",
    "LOCAL_AV_INPUT_LIMIT": "백신 검사 입력 형식 또는 5 MiB 크기 제한을 확인하지 못했습니다.",
    "LOCAL_AV_CLEAN": "로컬 ClamAV가 검사 범위 내 위협 미탐지를 보고했습니다. 모든 악성코드의 부재를 보장하지 않습니다.",
    "LOCAL_AV_DETECTED": "로컬 ClamAV가 위협 또는 의심 항목 탐지를 보고하여 전달을 보류합니다.",
    "LOCAL_AV_UNAVAILABLE": "127.0.0.1:3310의 로컬 ClamAV에 연결할 수 없어 요청한 백신 검사를 완료하지 못했습니다.",
    "LOCAL_AV_TIMEOUT": "로컬 백신 검사의 전체 대기 시간을 초과하여 전달을 보류합니다.",
    "LOCAL_AV_IO_ERROR": "로컬 백신과의 통신을 완료하지 못하여 전달을 보류합니다.",
    "LOCAL_AV_ENGINE_ERROR": "로컬 백신이 검사 오류를 보고하여 전달을 보류합니다.",
    "LOCAL_AV_RESPONSE_LIMIT": "로컬 백신 응답의 크기 한도를 초과하여 전달을 보류합니다.",
    "LOCAL_AV_RESPONSE_INVALID": "로컬 백신의 완전한 단일 검사 결과를 확인하지 못하여 전달을 보류합니다.",
}
_LIMITATIONS = [
    "기본 검사와 달리 ClamAV 엔진은 수신한 파일을 로컬 임시파일에 기록합니다. 이 어댑터 자체는 입력 파일을 생성하지 않습니다.",
    "ClamAV 엔진의 임시파일·로그·탐지 설정과 서명 데이터베이스의 최신성은 이 클라이언트가 검증하지 않습니다.",
    "연결은 고정된 루프백 주소에 한정되지만 ClamAV TCP 프로토콜은 엔진 신원을 인증하지 않습니다.",
]


def _result(status, reason):
    return {"status": status, "engine": ENGINE, "reason_code": reason,
            "message": _MESSAGES[reason], "limitations": list(_LIMITATIONS),
            "client_writes_input_file": False,
            "engine_uses_temporary_file": True,
            "signature_database_freshness": "NOT_VERIFIED"}


def scan_local_antivirus(data: bytes, *, enabled=False, temporary_files_allowed=False) -> dict:
    """Scan only after explicit opt-in; every incomplete/malformed reply holds.

    Only a complete, NUL-terminated, single ``stream: OK`` record followed by
    connection EOF is CLEAN. The protocol guide requires reading non-session
    replies until close; partial OK, duplicate results and trailing data fail.
    Returned values never include the input, signature name, daemon response,
    paths, or exception details.
    """
    if enabled is not True:
        return _result("NOT_RUN", "LOCAL_AV_DISABLED")
    if temporary_files_allowed is not True:
        return _result("NOT_RUN", "TEMPORARY_FILES_PERMISSION_REQUIRED")
    if not isinstance(data, bytes) or not data or len(data) > MAX_FILE_BYTES:
        return _result("ERROR", "LOCAL_AV_INPUT_LIMIT")
    deadline = time.monotonic() + SCAN_TIMEOUT_SECONDS
    connection = None
    connected = False

    def remaining():
        value = deadline - time.monotonic()
        if value <= 0:
            raise TimeoutError
        return value

    try:
        # AF_INET + a literal IPv4 address: no DNS, proxy or caller-selected host.
        connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        connection.settimeout(remaining())
        connection.connect(("127.0.0.1", 3310))
        connected = True

        def send(payload):
            connection.settimeout(remaining())
            connection.sendall(payload)

        send(b"zINSTREAM\0")
        for offset in range(0, len(data), CHUNK_BYTES):
            chunk = data[offset:offset + CHUNK_BYTES]
            send(struct.pack("!I", len(chunk)) + chunk)
        send(b"\0\0\0\0")
        response = bytearray()
        while True:
            connection.settimeout(remaining())
            chunk = connection.recv(min(1024, MAX_RESPONSE_BYTES - len(response) + 1))
            if not chunk:
                break
            response.extend(chunk)
            if len(response) > MAX_RESPONSE_BYTES:
                return _result("ERROR", "LOCAL_AV_RESPONSE_LIMIT")
        remaining()
        raw = bytes(response)
        if raw == b"stream: OK\0":
            return _result("CLEAN", "LOCAL_AV_CLEAN")
        if re.fullmatch(rb"stream: [\x20-\x7e]{1,240} FOUND\x00", raw):
            return _result("DETECTED", "LOCAL_AV_DETECTED")
        if re.fullmatch(rb"(?:stream: )?[\x20-\x7e]{1,1000} ERROR\x00", raw):
            return _result("ERROR", "LOCAL_AV_ENGINE_ERROR")
        return _result("ERROR", "LOCAL_AV_RESPONSE_INVALID")
    except (TimeoutError, socket.timeout):
        return _result("UNAVAILABLE", "LOCAL_AV_TIMEOUT")
    except OSError:
        return _result("ERROR" if connected else "UNAVAILABLE",
                       "LOCAL_AV_IO_ERROR" if connected else "LOCAL_AV_UNAVAILABLE")
    except Exception:
        # Never expose unexpected engine/protocol text in a report or audit log.
        return _result("ERROR", "LOCAL_AV_IO_ERROR")
    finally:
        if connection is not None:
            try:
                connection.close()
            except OSError:
                pass
