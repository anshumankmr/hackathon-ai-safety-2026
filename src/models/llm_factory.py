"""Factory for configured single-model inference providers."""
from pathlib import Path
from src.data.io import read_yaml
from src.models.providers.mock import MockProvider

def create_provider(config_path="configs/model.yaml"):
    cfg=read_yaml(Path(config_path))
    name=cfg.get("provider")
    if name=="mock": return MockProvider()
    if name=="openrouter":
        from src.models.providers.openrouter import OpenRouterProvider
        return OpenRouterProvider(cfg)
    if name=="local_huggingface":
        from src.models.providers.local_hf import LocalHuggingFaceProvider
        return LocalHuggingFaceProvider(cfg)
    raise ValueError(f"Unsupported provider: {name}")
