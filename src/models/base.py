"""Provider-neutral schemas and protocol for defensive facility analysis."""
from __future__ import annotations
from typing import Literal, Protocol, Any
from pydantic import Field, ConfigDict
from src.data.models import SentinelModel

Classification = Literal["APPLICABLE", "NOT_APPLICABLE", "UNKNOWN"]
class ThreatFinding(SentinelModel):
    threat_id: str
    classification: Classification
    affected_assets: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    severity: str | None = None
    confidence: float | None = Field(default=None, ge=0, le=1)
    uncertainties: list[str] = Field(default_factory=list)
    mapped_controls: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    explanation: str

class Usage(SentinelModel):
    prompt_tokens: int | None = None
    generated_tokens: int | None = None

class AnalysisResponse(SentinelModel):
    status: Literal["success", "error"] = "success"
    facility_id: str
    model_id: str
    model_version: str | None = None
    findings: list[ThreatFinding]
    usage: Usage = Field(default_factory=Usage)
    latency_ms: float | None = None
    generation_settings: dict[str, Any] = Field(default_factory=dict)
    gpu_metrics: dict[str, Any] = Field(default_factory=dict)
    raw_response: str | None = None

class GenerationConfig(SentinelModel):
    temperature: float = Field(default=0, ge=0)
    top_p: float = Field(default=1, gt=0, le=1)
    max_new_tokens: int = Field(default=1024, ge=1)
    repetition_penalty: float = Field(default=1, gt=0)
    seed: int | None = None

class BaseLLMProvider(Protocol):
    def load_model(self) -> None: ...
    def generate(self, messages: list[dict[str,str]], generation_config: GenerationConfig) -> tuple[str,dict[str,Any]]: ...
    def unload_model(self) -> None: ...
    def get_model_metadata(self) -> dict[str,Any]: ...
