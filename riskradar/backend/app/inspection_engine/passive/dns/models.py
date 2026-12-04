"""Typed response models for passive DNS inspection."""
from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class DNSRecordEvidence(BaseModel):
    record_type: str
    values: list[str] = Field(default_factory=list)
    ttl: int | None = None
    rcode: str
    resolver: str
    queried_at: datetime = Field(default_factory=utc_now)
    authoritative: bool = False
    authenticated_data: bool = False
    error: str | None = None


class ValidationItem(BaseModel):
    check: str
    status: str
    message: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str
    domain: str
    record_type: str
    title: str
    description: str
    severity: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    observed_at: datetime = Field(default_factory=utc_now)
    remediation: str
    documentation: str | None = None


class DNSInspectionResult(BaseModel):
    domain: str
    inspected_at: datetime = Field(default_factory=utc_now)
    records: list[DNSRecordEvidence]
    validations: list[ValidationItem]
    findings: list[Finding]
    dnssec: dict[str, Any]
    resolver_comparison: dict[str, Any]
    score: dict[str, Any]
