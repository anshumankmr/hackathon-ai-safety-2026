"""Typed interchange models; identifiers are source-provided, never synthesized here."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class SentinelModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class EvidenceReference(SentinelModel):
    source: str = Field(min_length=1, description="Source name or catalog key")
    locator: str = Field(min_length=1, description="URL, document section, or source-native locator")
    quote: str | None = None


class ThreatFinding(SentinelModel):
    """A model or analyst finding with auditable evidence and explicit uncertainty."""
    threat_id: str | None = Field(default=None, description="Use only a source- or dataset-assigned ID")
    title: str = Field(min_length=1)
    target_asset_id: str | None = None
    vector: str | None = None
    applicability: str | None = None
    evidence: list[EvidenceReference] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    unknown: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class DatasetManifest(SentinelModel):
    dataset_name: str = Field(min_length=1)
    version: str = Field(min_length=1, description="Immutable dataset release label")
    created_at: datetime | None = None
    schema_version: str = Field(min_length=1)
    record_count: int = Field(ge=0)
    source_revisions: list[str] = Field(default_factory=list)
    content_sha256: str | None = None
    notes: str | None = None
