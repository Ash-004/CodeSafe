"""Canonical sorted JSON writer for deterministic outputs.

- sort_keys=True (object key order)
- floats serialized via json default (no NaN/Inf — explicit reject)
- newline at EOF
- bytes are utf-8
"""
from __future__ import annotations

import json
import math
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from praetor.core.models import Finding


def _reject_non_finite(o: Any) -> Any:
    if isinstance(o, float) and not math.isfinite(o):
        raise ValueError(f"non-finite float in payload: {o}")
    return o


def to_canonical_json(obj: Any) -> str:
    return json.dumps(
        obj,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        indent=2,
        default=str,
    ) + "\n"


def findings_to_canonical(findings: Iterable[Finding]) -> str:
    payload = {
        "schema": "praetor-findings/1",
        "findings": sorted(
            [f.model_dump() for f in findings],
            key=lambda d: (d.get("severity", ""), d.get("id", "")),
        ),
    }
    # Walk and reject non-finite floats
    for d in payload["findings"]:
        for v in _walk_floats(d):
            _reject_non_finite(v)
    return to_canonical_json(payload)


def _walk_floats(obj: Any) -> Iterable[float]:
    if isinstance(obj, float):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _walk_floats(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_floats(v)


def write_canonical(findings: Iterable[Finding], path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = findings_to_canonical(findings)
    path.write_text(text)
    return text


__all__ = ["findings_to_canonical", "to_canonical_json", "write_canonical"]
