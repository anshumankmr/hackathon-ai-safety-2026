"""Strict JSON parsing for provider output; semantic evidence checks are separate."""
import json
from pydantic import ValidationError
from src.models.base import AnalysisResponse

class StructuredOutputError(ValueError):
    pass

def parse_response(raw: str, *, facility_id: str, model_id: str, model_version: str | None, usage: dict, latency_ms: float, generation_settings: dict, gpu_metrics: dict) -> AnalysisResponse:
    text=raw.strip()
    if text.startswith("```"):
        text=text.split("\n",1)[-1].rsplit("```",1)[0].strip()
    try:
        payload=json.loads(text)
        if isinstance(payload,dict) and "findings" in payload:
            findings=payload["findings"]
        elif isinstance(payload,list):
            findings=payload
        else:
            raise ValueError("Expected a JSON object with findings or a JSON array")
        return AnalysisResponse(facility_id=facility_id,model_id=model_id,model_version=model_version,findings=findings,usage=usage,latency_ms=latency_ms,generation_settings=generation_settings,gpu_metrics=gpu_metrics,raw_response=raw)
    except (json.JSONDecodeError, ValidationError, ValueError) as exc:
        raise StructuredOutputError(f"Model output failed JSON/schema validation: {exc}") from exc
