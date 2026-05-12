"""pydantic-settings YAML loader with PRAETOR__* env override.

Hierarchy (lowest to highest):
  1. defaults baked into model
  2. praetor.yaml (path via --config or PRAETOR__CONFIG_PATH)
  3. environment variables prefixed PRAETOR__ (double underscore = nesting)
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class StageRouting(BaseModel):
    spec_mine: str = "anthropic:claude-sonnet-4-6"
    verify: str = "anthropic:claude-opus-4-7"
    logic: str = "anthropic:claude-opus-4-7"
    mctsr: str = "anthropic:claude-opus-4-7"


class CacheConfig(BaseModel):
    db_path: Path = Path(".praetor/cache.db")
    enabled: bool = True


class AuditConfig(BaseModel):
    log_path: Path = Path(".praetor/audit.jsonl")
    enabled: bool = True


class CodeqlConfig(BaseModel):
    bin: str = "codeql"
    build_mode: Literal["none", "autobuild", "manual"] = "none"


class ScanConfig(BaseModel):
    cwe_allowlist: list[str] = Field(default_factory=list)
    confidence_gate: float = 0.7
    deep_mode: bool = False
    max_paths_per_cwe: int = 50
    max_endpoints: int = 200


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PRAETOR__",
        env_nested_delimiter="__",
        case_sensitive=False,
    )

    routing: StageRouting = Field(default_factory=StageRouting)
    cache: CacheConfig = Field(default_factory=CacheConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    codeql: CodeqlConfig = Field(default_factory=CodeqlConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)


def load_settings(config_path: Path | None = None) -> Settings:
    """Load settings from YAML (if given) then overlay env vars."""
    yaml_data: dict[str, Any] = {}
    cfg = config_path or _config_path_from_env()
    if cfg and cfg.exists():
        yaml_data = yaml.safe_load(cfg.read_text()) or {}
    return Settings(**yaml_data)


def _config_path_from_env() -> Path | None:
    p = os.environ.get("PRAETOR__CONFIG_PATH")
    return Path(p) if p else None


__all__ = ["Settings", "StageRouting", "CacheConfig", "AuditConfig", "CodeqlConfig", "ScanConfig", "load_settings"]
