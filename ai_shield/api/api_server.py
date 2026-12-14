"""Loopback-only, bounded in-memory API. Never logs request bodies or filenames."""

from __future__ import annotations

import base64
import hmac
import json
import logging
import os
import re
import secrets
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from ai_shield.api.scan_payloads import InvalidPayload, parse_file, parse_paste
from ai_shield.core.security_core import SecurityPipeline
from ai_shield.shared import BASE_DIR, MAX_FILE_BYTES, RULESET_VERSION, load_policy

MAX_BODY = 8 * 1024 * 1024
AUTH_PATH = BASE_DIR / "data" / "local_auth.json"
logging.getLogger("uvicorn.access").disabled = True


def get_local_token() -> str:
    """Provision authentication only; this file intentionally contains a local secret."""
    token = os.getenv("AI_SHIELD_TOKEN")
    if token:
        if len(token) < 24:
            raise RuntimeError("AI_SHIELD_TOKEN must contain at least 24 characters")
        return token
    AUTH_PATH.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation avoids overwriting a token another local process just made.
    try:
        with AUTH_PATH.open("x", encoding="utf-8") as handle:
            token = secrets.token_urlsafe(32)
            json.dump({"token": token}, handle)
        try:
            AUTH_PATH.chmod(0o600)
        except OSError:
            pass  # On Windows the containing user's directory ACL applies.
        return token
    except FileExistsError:
        value = json.loads(AUTH_PATH.read_text(encoding="utf-8"))
        token = value.get("token", "")
        if not isinstance(token, str) or len(token) < 24:
            raise RuntimeError("Invalid local authentication configuration")
        return token


class BodyLimitMiddleware:
    """Read at most MAX_BODY bytes, including chunked requests with no length header."""

    def __init__(self, app: Any, limit: int = MAX_BODY):
        self.app, self.limit = app, limit

    async def __call__(self, scope: dict, receive: Any, send: Any):
        if scope["type"] != "http" or scope.get("method") != "POST":
            return await self.app(scope, receive, send)
        headers = dict(scope.get("headers", []))
        try:
            declared = int(headers.get(b"content-length", b"0"))
        except ValueError:
            return await JSONResponse({"error": "invalid_content_length"}, 422)(scope, receive, send)
        if declared < 0 or declared > self.limit:
            return await JSONResponse({"error": "request_too_large"}, 413)(scope, receive, send)
        parts, count = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            count += len(chunk)
            if count > self.limit:
                parts.clear()
                return await JSONResponse({"error": "request_too_large"}, 413)(scope, receive, send)
            parts.append(chunk)
            if not message.get("more_body", False):
                break
        body = b"".join(parts)
        parts.clear()
        delivered = False

        async def bounded_receive():
            nonlocal delivered, body
            if not delivered:
                delivered = True
                result = {"type": "http.request", "body": body, "more_body": False}
                body = b""
                return result
            return await receive()

        try:
            await self.app(scope, bounded_receive, send)
        finally:
            body = b""


PUBLIC_FIELDS = (
    "scan_id",
    "input_sha256",
    "source_type",
    "verdict",
    "risk_score",
    "findings",
    "sanitized_text",
    "can_sanitize",
    "reason_codes",
    "limitations",
    "ruleset_version",
    "policy_version",
    "elapsed_ms",
    "stages",
    "hash_basis",
    "coverage",
)
OUTPUT_FORMATS = {
    "PNG": ("png", "image/png"),
    "JPEG": ("jpg", "image/jpeg"),
    "WEBP": ("webp", "image/webp"),
    "PDF": ("pdf", "application/pdf"),
    **dict.fromkeys(("TXT", "TEXT", "HTML", "HWP", "HWPX", "DOCX"), ("txt", "text/plain")),
}


def public_result(result: dict) -> dict:
    """Expose only public fields and bounded, verified output bytes."""
    response = {key: result[key] for key in PUBLIC_FIELDS if key in result}
    verdict = result.get("verdict")
    eligible = verdict in {"ALLOW", "SANITIZE"}
    if result.get("source_type") == "file" and (not eligible or result.get("can_sanitize") is not True):
        response["sanitized_text"] = None

    payload = result.get("clean_bytes")
    if not eligible or payload is None or len(payload) > MAX_FILE_BYTES:
        return response
    if verdict == "SANITIZE" and not result.get("can_sanitize"):
        return response

    kind = str(result.get("details", {}).get("detected_format", "")).upper()
    extension, mime = OUTPUT_FORMATS.get(kind, ("bin", "application/octet-stream"))
    response.update(
        clean_file_base64=base64.b64encode(payload).decode("ascii"),
        clean_filename=f"ai-shield-clean.{extension}",
        clean_mime_type=mime,
    )
    return response


def create_app() -> FastAPI:
    application = FastAPI(title="AI Shield Local API", docs_url=None, redoc_url=None, openapi_url=None)
    policy = load_policy()
    extension_origins = [
        x
        for x in policy.get("allowed_extension_origins", [])
        if isinstance(x, str) and re.fullmatch(r"chrome-extension://[a-p]{32}", x)
    ]
    application.add_middleware(BodyLimitMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=["http://127.0.0.1:8000", "http://localhost:8000", "http://127.0.0.1:8501"]
        + extension_origins,
        allow_methods=["POST", "GET", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
        allow_credentials=False,
        max_age=600,
    )
    application.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "[::1]"])
    application.state.token = get_local_token()

    @application.get("/health")
    async def health():
        return {"version": RULESET_VERSION, "ready": True, "mode": "local_rules"}

    @application.get("/demo", response_class=HTMLResponse)
    async def demo():
        return HTMLResponse(
            Path(__file__).with_name("demo.html").read_text(encoding="utf-8"),
            headers={
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'none'; img-src data:; base-uri 'none'; form-action 'none'",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            },
        )

    async def scan(request: Request, file_scan: bool):
        authorization = request.headers.get("authorization", "")
        candidate = authorization[7:] if authorization.startswith("Bearer ") else ""
        if not hmac.compare_digest(candidate.encode("utf-8"), application.state.token.encode("utf-8")):
            return JSONResponse({"error": "authentication_required"}, 401)
        if request.headers.get("content-type", "").split(";", 1)[0].strip() != "application/json":
            return JSONResponse({"error": "json_required"}, 422)
        payload = None
        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                return JSONResponse({"error": "invalid_request"}, 422)
            engine = SecurityPipeline()
            active_policy = load_policy()  # Client input cannot weaken the server policy.
            if file_scan:
                filename, data = parse_file(payload)
                result = engine.scan_file(filename, data, active_policy, context={"visual_review": True})
                data = b""
            else:
                text, html = parse_paste(payload)
                context = {"html": html} if html is not None else None
                result = engine.scan_text(text, active_policy, context=context)
            return JSONResponse(
                public_result(result),
                headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
            )
        except InvalidPayload as exc:
            return JSONResponse({"error": exc.code}, exc.status)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return JSONResponse({"error": "invalid_json"}, 422)
        except Exception:  # noqa: BLE001 - never expose scanner errors or request data at the HTTP boundary.
            return JSONResponse({"error": "internal_scan_error", "verdict": "ERROR"}, 500)
        finally:
            if isinstance(payload, dict):
                payload.clear()
            request._body = b""
            request._json = None

    @application.post("/api/scan-paste")
    async def scan_paste(request: Request):
        return await scan(request, False)

    @application.post("/api/scan-file")
    async def scan_file(request: Request):
        return await scan(request, True)

    return application


app = create_app()
