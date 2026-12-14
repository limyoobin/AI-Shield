"""Authenticated in-memory transport and privacy regressions."""
import base64
import importlib

import pytest
from fastapi.testclient import TestClient

TOKEN = "synthetic-local-auth-only-0123456789"


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("AI_SHIELD_TOKEN", TOKEN)
    module = importlib.import_module("ai_shield.api.api_server")
    from ai_shield.core.security_core import SecurityPipeline
    monkeypatch.setattr(module, "SecurityPipeline", lambda: SecurityPipeline(audit=False))
    return TestClient(module.create_app(), base_url="http://127.0.0.1")


def headers():
    return {"Authorization": "Bearer " + TOKEN}


def test_auth_health_host_and_docs(client):
    assert client.get("/health").json()["ready"] is True
    assert client.get("/docs").status_code == 404
    assert client.get("/health", headers={"host":"evil.test"}).status_code == 400
    assert client.post("/api/scan-paste", json={"text":"normal"}).status_code == 401
    assert client.post("/api/scan-paste", json={"text":"normal"}, headers={"Authorization":"Bearer wrong"}).status_code == 401


def test_paste_secret_masked_and_html_hashed(client):
    original="Contact demo@example.com; password=SyntheticOnly42!"
    result=client.post("/api/scan-paste",json={"text":original},headers=headers())
    assert result.status_code == 200
    value=result.json()
    assert value["verdict"]=="SANITIZE" and value["can_sanitize"]
    assert "demo@example.com" not in result.text and "SyntheticOnly42" not in result.text
    plain=client.post("/api/scan-paste",json={"text":"report"},headers=headers()).json()
    rich=client.post("/api/scan-paste",json={"text":"report","html":"<p>report</p>"},headers=headers()).json()
    assert plain["input_sha256"] != rich["input_sha256"]


def test_errors_do_not_echo_inputs_or_encoded_values(client):
    value="private@example.com password=SecretSynthetic99"
    encoded=base64.b64encode(value.encode()).decode()
    for payload in [{"filename":value,"content_base64":encoded+"!"}, {"filename":value,"content_base64":3}]:
        response=client.post("/api/scan-file",json=payload,headers=headers())
        assert response.status_code==422
        assert value not in response.text and encoded not in response.text and "private@example.com" not in response.text
    response=client.post("/api/scan-paste",json={"text":value,"policy":{"dlp":False}},headers=headers())
    assert response.status_code==422 and value not in response.text
    response=client.post("/api/scan-paste",content='{"text":"'+value,headers={**headers(),"Content-Type":"application/json"})
    assert response.status_code==422 and value not in response.text


def test_size_limits(client):
    assert client.post("/api/scan-paste",json={"text":"a"*100001},headers=headers()).status_code==413
    assert client.post("/api/scan-paste",json={"text":"a","html":"x"*500001},headers=headers()).status_code==413
    assert client.post("/api/scan-file",json={"filename":"x.txt","content_base64":"YQ=="*1800000},headers=headers()).status_code==413


def test_actual_chunked_bytes_limited_without_content_length(client):
    import asyncio

    from ai_shield.api.api_server import BodyLimitMiddleware
    sent=[]
    messages=iter([{"type":"http.request","body":b"a"*6,"more_body":True},
                   {"type":"http.request","body":b"b"*6,"more_body":False}])
    async def receive(): return next(messages)
    async def send(message): sent.append(message)
    async def downstream(scope,receive,send): raise AssertionError("oversized input reached app")
    asyncio.run(BodyLimitMiddleware(downstream,limit=10)({"type":"http","method":"POST","headers":[]},receive,send))
    assert sent[0]["status"]==413


def test_preflight_does_not_authorize_scan(client):
    response=client.options("/api/scan-paste",headers={"Origin":"http://127.0.0.1:8501","Access-Control-Request-Method":"POST","Access-Control-Request-Headers":"authorization,content-type"})
    assert response.status_code==200
    assert response.headers["access-control-allow-origin"]=="http://127.0.0.1:8501"
    assert client.post("/api/scan-paste",json={"text":"ordinary"},headers={"Origin":"http://127.0.0.1:8501"}).status_code==401
    response=client.options("/api/scan-paste",headers={"Origin":"https://evil.test","Access-Control-Request-Method":"POST"})
    assert response.status_code==400


def test_file_real_png_and_fake_pdf(client):
    from ai_shield.tools.sample_generator import _ocr_image, normal_png
    clean = _ocr_image("Public library hours", (0, 0, 0))
    data = clean + b"\nPrinting note"
    response=client.post("/api/scan-file",json={"filename":"input.png","content_base64":base64.b64encode(data).decode()},headers=headers())
    assert response.status_code==200
    result=response.json()
    assert result["verdict"]=="SANITIZE" and result["can_sanitize"]
    assert base64.b64decode(result["clean_file_base64"]) == clean
    unreadable = client.post("/api/scan-file", json={"filename":"empty.png",
        "content_base64":base64.b64encode(normal_png()).decode()}, headers=headers()).json()
    assert unreadable["verdict"] == "REVIEW" and "VISUAL_TEXT_UNREADABLE" in unreadable["reason_codes"]
    assert "clean_file_base64" not in unreadable
    bad=client.post("/api/scan-file",json={"filename":"x.pdf","content_base64":base64.b64encode(b"MZ synthetic non executable").decode()},headers=headers()).json()
    assert bad["verdict"]=="BLOCK" and "clean_file_base64" not in bad


def test_exception_safe_error(client,monkeypatch):
    from ai_shield.api import api_server
    class Broken:
        def scan_text(self,*args,**kwargs): raise RuntimeError("SECRET-INTERNAL-ARGUMENT")
    monkeypatch.setattr(api_server,"SecurityPipeline",Broken)
    response=client.post("/api/scan-paste",json={"text":"private@example.com"},headers=headers())
    assert response.status_code==500
    assert "SECRET" not in response.text and "private@example.com" not in response.text
