"""Validated application configuration loaded from YAML."""
from pathlib import Path
from pydantic import Field
from src.data.models import SentinelModel
from src.data.io import read_yaml


class AppConfig(SentinelModel):
    seed: int = 42
    log_level: str = "INFO"
    data_root: Path = Path("datasets")
    knowledge_base_root: Path = Path("knowledge_base")


def load_config(path: Path) -> AppConfig:
    payload = read_yaml(path)
    return AppConfig.model_validate(payload or {})
