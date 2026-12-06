"""Typed models for the analyst-authored, source-linked threat taxonomy."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class TaxonomyModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class SourceReference(TaxonomyModel):
    source_id: str = Field(min_length=1)
    reference_id: str | None = None
    section_id: str | None = None
    title: str = Field(min_length=1)
    source_version: str | None = None

    @model_validator(mode="after")
    def has_locator(self) -> "SourceReference":
        if not self.reference_id and not (self.section_id and self.title):
            raise ValueError("A source reference needs a native reference_id or section_id and title")
        return self


class ThreatCategory(TaxonomyModel):
    category_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)


class ThreatVector(TaxonomyModel):
    internal_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    relevant_asset_types: list[str] = Field(min_length=1)
    required_preconditions: list[str] = Field(min_length=1)
    evidence_requirements: list[str] = Field(min_length=1)
    defensive_recommendations: list[str] = Field(min_length=1)
    provenance: list[SourceReference] = Field(min_length=1)


class ThreatTaxonomy(TaxonomyModel):
    schema_version: str = Field(min_length=1)
    categories: list[ThreatCategory] = Field(min_length=1)
    entries: list[ThreatVector] = Field(min_length=1)


class SecurityControl(TaxonomyModel):
    source_id: str = Field(min_length=1)
    reference_id: str = Field(min_length=1)
    section_id: str | None = None
    title: str = Field(min_length=1)
    source_version: str | None = None
    provenance: list[SourceReference] = Field(min_length=1)


class SecurityControlCatalog(TaxonomyModel):
    schema_version: str = Field(min_length=1)
    entries: list[SecurityControl] = Field(min_length=1)


Confidence = Literal["DIRECT", "PARTIAL", "INFERRED", "UNMAPPED"]


class ThreatReferenceMapping(TaxonomyModel):
    target: SourceReference | None = None
    confidence: Confidence
    rationale: str = Field(min_length=1)
    source_basis: list[SourceReference] = Field(min_length=1)

    @model_validator(mode="after")
    def unmapped_has_no_target(self) -> "ThreatReferenceMapping":
        if self.confidence == "UNMAPPED" and self.target is not None:
            raise ValueError("UNMAPPED mappings must not name a target")
        if self.confidence != "UNMAPPED" and self.target is None:
            raise ValueError("Mapped relationships must identify a target")
        return self


class ControlMapping(TaxonomyModel):
    target: SourceReference
    confidence: Confidence
    rationale: str = Field(min_length=1)
    source_basis: list[SourceReference] = Field(min_length=1)


class ThreatMapping(TaxonomyModel):
    internal_id: str = Field(min_length=1)
    external_references: list[ThreatReferenceMapping] = Field(default_factory=list)
    control_mappings: list[ControlMapping] = Field(default_factory=list)


class MappingDocument(TaxonomyModel):
    schema_version: str = Field(min_length=1)
    entries: list[ThreatMapping] = Field(min_length=1)
