"""Model-independent facility analysis entry point."""
import time
from pathlib import Path
from src.data.io import read_yaml
from src.models.base import GenerationConfig
from src.models.llm_factory import create_provider
from src.models.prompt_templates import build_messages
from src.models.structured_output import parse_response

_PROVIDER=None; _CONFIG=None
def analyse_facility(manifest, security_context=None, *, config_path="configs/model.yaml", provider=None):
    global _PROVIDER,_CONFIG
    config=read_yaml(Path(config_path)); gen=GenerationConfig.model_validate(config.get("generation",{}))
    instance=provider or (_PROVIDER if _CONFIG==str(config_path) else None) or create_provider(config_path)
    _PROVIDER=instance; _CONFIG=str(config_path)
    instance.load_model(); started=time.perf_counter()
    raw,usage=instance.generate(build_messages(manifest,security_context),gen); latency=(time.perf_counter()-started)*1000
    meta=instance.get_model_metadata(); gpu=usage.pop("gpu_metrics",{})
    return parse_response(raw,facility_id=manifest.facility_id,model_id=meta.get("model_id",config["model"]["id"]),model_version=meta.get("revision"),usage=usage,latency_ms=latency,generation_settings=gen.model_dump(),gpu_metrics=gpu)
def unload_model():
    global _PROVIDER,_CONFIG
    if _PROVIDER is not None: _PROVIDER.unload_model()
    _PROVIDER=None; _CONFIG=None
