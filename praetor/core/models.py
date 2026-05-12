"""All cross-stage pydantic schemas. No untyped dicts allowed downstream."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Parameter(BaseModel):
    model_config = ConfigDict(frozen=True)
    name: str
    type: str
    annotation: str | None = None


class Location(BaseModel):
    model_config = ConfigDict(frozen=True)
    file: str
    line: int
    column: int | None = None
    end_line: int | None = None
    end_column: int | None = None


class PathNode(BaseModel):
    model_config = ConfigDict(frozen=True)
    file: str
    line: int
    qualified_name: str
    code: str | None = None
    kind: Literal["source", "sink", "sanitizer", "step"] = "step"


class Endpoint(BaseModel):
    qualified_name: str
    file: str
    line: int
    framework: Literal["spring", "jaxrs", "servlet", "kafka", "main", "other"]
    http_method: str | None = None
    path_template: str | None = None
    auth: list[str] = Field(default_factory=list)
    parameters: list[Parameter] = Field(default_factory=list)


class Spec(BaseModel):
    api: str
    kind: Literal["source", "sink", "sanitizer", "passthrough"]
    args: list[int] = Field(default_factory=list)
    cwe: str
    confidence: float = Field(ge=0.0, le=1.0)
    source: Literal["mined", "manual", "registry"]


class CandidatePath(BaseModel):
    cwe: str
    source_node: str
    sink_node: str
    nodes: list[PathNode]
    found_by: Literal["codeql", "bfs-fallback"]


class Verdict(BaseModel):
    is_exploitable: bool
    confidence: float = Field(ge=0.0, le=1.0)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    reasoning: str
    attack_payload: str | None = None
    deep_mode_used: bool = False


class Finding(BaseModel):
    id: str
    cwe: str
    title: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    confidence: float = Field(ge=0.0, le=1.0)
    location: Location
    path: CandidatePath | None = None
    verdict: Verdict
    scanner: str


class Manifest(BaseModel):
    """Signed audit-ready record of a single scan."""

    scan_id: str
    timestamp: str
    repo_url: str | None = None
    repo_sha: str | None = None
    config_hash: str
    model_versions: dict[str, str] = Field(default_factory=dict)
    prompt_hashes: dict[str, str] = Field(default_factory=dict)
    inputs_hash: str
    findings_hash: str
    duration_ms: int = 0


__all__ = [
    "Parameter",
    "Location",
    "PathNode",
    "Endpoint",
    "Spec",
    "CandidatePath",
    "Verdict",
    "Finding",
    "Manifest",
]
