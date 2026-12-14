"""Shared deterministic contracts. Keep user data and settings at the project root."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path

from filelock import FileLock

BASE_DIR = Path(__file__).resolve().parents[1]
RULESET_VERSION = "ai-shield-rules-1.9.1"
TEXT_DOCUMENT_EXTENSIONS = frozenset({".txt", ".html", ".htm", ".hwp", ".hwpx", ".docx"})
RASTER_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp"})
VISUAL_EXTENSIONS = RASTER_EXTENSIONS | {".pdf"}
INSPECTED_EXTENSIONS = TEXT_DOCUMENT_EXTENSIONS | VISUAL_EXTENSIONS | {".doc", ".docm"}
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_TEXT_CHARS = 100_000
MAX_HTML_CHARS = 500_000
DEFAULT_POLICY = {
    "version": "policy-1", "mode": "Standalone Local Mode", "department": "연구개발",
    "allowed_domains": ["naver.com", "github.com", "example.com"],
    "allow_subdomains": True,
    "departments": {"연구개발": ["github.com", "example.com"], "인사": ["example.com"], "일반": ["naver.com", "github.com", "example.com"]},
    "dlp": {"api_key": True, "email": True, "phone": True, "password": True, "rrn": True, "entropy_threshold": 3.0},
    "ocr_enabled": False, "ocr_required": False,
    "allowed_extension_origins": [],
    "risk_weights": {"LOW": 10, "MEDIUM": 30, "HIGH": 65, "CRITICAL": 90},
}

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def canonical_text_bytes(text: str, html: str | None = None) -> bytes:
    # Always these two keys; UTF-8, no Unicode normalization, no insignificant space.
    return json.dumps({"text": text, "html": html}, ensure_ascii=False,
                      sort_keys=True, separators=(",", ":")).encode("utf-8")

def load_policy() -> dict:
    path = BASE_DIR / "config" / "policy.json"
    if not path.exists():
        return copy.deepcopy(DEFAULT_POLICY)
    with FileLock(str(path) + ".lock", timeout=10):
        raw = json.loads(path.read_text(encoding="utf-8"))
    policy = copy.deepcopy(DEFAULT_POLICY)
    policy.update(raw)
    policy["dlp"] = {**DEFAULT_POLICY["dlp"], **raw.get("dlp", {})}
    return policy

def save_policy(policy: dict) -> dict:
    # A local user controls this configuration. No request body overrides it.
    clean = {key: copy.deepcopy(policy.get(key, val)) for key, val in DEFAULT_POLICY.items()}
    clean["version"] = "policy-" + sha256(json.dumps({k:v for k,v in clean.items() if k != "version"},
                                                    sort_keys=True, ensure_ascii=False).encode())[:12]
    path = BASE_DIR / "config" / "policy.json"
    path.parent.mkdir(exist_ok=True)
    with FileLock(str(path) + ".lock", timeout=10):
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(clean, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)
    return clean

def make_finding(rule_id: str, threat_type: str, severity: str, location: dict, explanation: str) -> dict:
    return {"rule_id": rule_id, "threat_type": threat_type, "severity": severity,
            "location": location, "evidence": "[REDACTED]", "explanation": explanation}

def stages() -> dict:
    return {key: {"status": "SKIPPED", "reason": reason} for key, reason in {
        "A": "텍스트 입력에는 파일 매직 넘버 검사를 적용하지 않습니다.",
        "B": "콘텐츠 검사가 수행되지 않았습니다.", "C": "DLP 검사가 수행되지 않았습니다.",
        "D": "RAG 등록 요청이 아닙니다.", "E": "도구 호출 제안이 없습니다."
    }.items()}
