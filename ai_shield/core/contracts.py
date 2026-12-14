"""Validated common result contract shared by all text/file entry points."""
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Finding(BaseModel):
    model_config = ConfigDict(extra="allow")
    rule_id: str
    threat_type: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    location: dict[str, Any]
    evidence: str
    explanation: str

class StageResult(BaseModel):
    status: Literal["PASS", "DETECTED", "BLOCKED", "SKIPPED", "ERROR"]
    reason: str

class ScanResult(BaseModel):
    model_config = ConfigDict(extra="allow")
    scan_id: str
    input_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    source_type: Literal["text", "file", "action"]
    verdict: Literal["ALLOW", "SANITIZE", "BLOCK", "REVIEW", "ERROR"]
    risk_score: int = Field(ge=0, le=100)
    findings: list[Finding]
    sanitized_text: str | None = None
    clean_bytes: bytes | None = None
    can_sanitize: bool
    reason_codes: list[str]
    limitations: list[str]
    ruleset_version: str
    policy_version: str
    elapsed_ms: float = Field(ge=0)
    stages: dict[str, StageResult]
