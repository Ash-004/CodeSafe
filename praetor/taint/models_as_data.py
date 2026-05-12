"""Convert mined `Spec`s to CodeQL data extensions (`.ext.yml`).

CodeQL v2.18+ models-as-data shape (per CWE):

    extensions:
      - addsTo:
          pack: codeql/java-all
          extensible: sourceModel
        data:
          - ["javax.servlet.http", "HttpServletRequest", true, "getParameter",
             "(String)", "", "ReturnValue", "remote", "ai-generated"]

For sinks the row uses `Argument[N]` instead of `ReturnValue` and a per-CWE
`kind` string ("sql-injection" etc) that the stock query already filters on.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

import yaml

from praetor.core.models import Spec

# CWE → CodeQL kind label used by stock queries.
# Pattern-bug CWEs (327/330/798/295/614/434) have no useful taint kind —
# omitted; their detection goes through the BFS fallback + Phase 5 verifier.
CWE_TO_KIND: dict[str, str] = {
    "CWE-89": "sql-injection",
    "CWE-22": "path-injection",
    "CWE-78": "command-injection",
    "CWE-79": "html-injection",
    "CWE-918": "request-forgery",
    "CWE-502": "unsafe-deserialization",
    "CWE-611": "xxe",
    "CWE-94": "code-injection",
    "CWE-90": "ldap-injection",
    "CWE-643": "xpath-injection",
    "CWE-917": "jndi-injection",
    "CWE-601": "url-redirection",
    "CWE-93": "response-splitting",
    "CWE-1336": "template-injection",
}

PACK_TARGET = "codeql/java-all"
PROVENANCE = "ai-generated"


# `java.sql.Statement.executeQuery(java.lang.String)` → (package, type, method, sig)
_SIG_RE = re.compile(r"^(?P<owner>[^()]+)\((?P<sig>[^)]*)\)$")


def parse_api(api: str) -> tuple[str, str, str, str] | None:
    """Split an FQN(sig) into (package, type, method, parens-wrapped-sig).

    Returns None if the api doesn't look like a method call we can handle.
    """
    m = _SIG_RE.match(api.strip())
    if not m:
        return None
    owner_path = m.group("owner")
    sig = f"({m.group('sig')})"
    if "." not in owner_path:
        return None
    type_path, method = owner_path.rsplit(".", 1)
    if "." not in type_path:
        return None
    package, type_name = type_path.rsplit(".", 1)
    if not package or not type_name or not method:
        return None
    return package, type_name, method, sig


def _row_for_source(spec: Spec) -> list | None:
    parsed = parse_api(spec.api)
    if parsed is None:
        return None
    package, type_, method, sig = parsed
    return [package, type_, True, method, sig, "", "ReturnValue", "remote", PROVENANCE]


def _row_for_sink(spec: Spec, kind: str) -> list[list]:
    parsed = parse_api(spec.api)
    if parsed is None:
        return []
    package, type_, method, sig = parsed
    args = spec.args or [0]
    return [
        [package, type_, True, method, sig, "", f"Argument[{i}]", kind, PROVENANCE]
        for i in args
    ]


def _row_for_sanitizer(spec: Spec, kind: str) -> list[list]:
    parsed = parse_api(spec.api)
    if parsed is None:
        return []
    package, type_, method, sig = parsed
    args = spec.args or [0]
    return [
        [package, type_, True, method, sig, "", f"Argument[{i}]", kind, PROVENANCE]
        for i in args
    ]


def _row_for_passthrough(spec: Spec) -> list[list]:
    parsed = parse_api(spec.api)
    if parsed is None:
        return []
    package, type_, method, sig = parsed
    args = spec.args or [0]
    return [
        [package, type_, True, method, sig, "", f"Argument[{i}]", "ReturnValue", "value", "manual"]
        for i in args
    ]


def build_extensions(specs: Iterable[Spec]) -> dict[str, list[list]]:
    """Group spec rows by `extensible` model name (sourceModel / sinkModel / etc)."""
    out: dict[str, list[list]] = defaultdict(list)
    for s in specs:
        if s.confidence < 0.5:
            continue  # filter low-confidence rows; verifier still sees them via BFS
        if s.cwe not in CWE_TO_KIND:
            continue  # pattern-bug CWE — handled by BFS / verifier
        kind_label = CWE_TO_KIND[s.cwe]
        if s.kind == "source":
            row = _row_for_source(s)
            if row is not None:
                out["sourceModel"].append(row)
        elif s.kind == "sink":
            out["sinkModel"].extend(_row_for_sink(s, kind_label))
        elif s.kind == "sanitizer":
            out["sanitizerModel"].extend(_row_for_sanitizer(s, kind_label))
        elif s.kind == "passthrough":
            out["summaryModel"].extend(_row_for_passthrough(s))
    return dict(out)


def write_extension_yaml(specs: Iterable[Spec], out_dir: Path) -> Path:
    """Emit a single combined `.ext.yml` under `out_dir/models/`. Returns its path."""
    grouped = build_extensions(specs)
    extensions: list[dict] = []
    for ext_name, rows in grouped.items():
        if not rows:
            continue
        # CodeQL accepts duplicate rows but dedup is cheap and cleaner
        unique = sorted({tuple(r): r for r in rows}.values())
        extensions.append(
            {
                "addsTo": {"pack": PACK_TARGET, "extensible": ext_name},
                "data": [list(r) for r in unique],
            }
        )
    models_dir = out_dir / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    yml_path = models_dir / "praetor-mined.model.yml"
    yml_path.write_text(yaml.safe_dump({"extensions": extensions}, sort_keys=False))
    return yml_path


def write_qlpack_yaml(out_dir: Path, name: str = "praetor/java-models") -> Path:
    """Emit the qlpack manifest required for CodeQL to load the extensions."""
    out_dir.mkdir(parents=True, exist_ok=True)
    pack = {
        "name": name,
        "version": "0.0.1",
        "library": True,
        "extensionTargets": {PACK_TARGET: "*"},
        "dataExtensions": ["models/**/*.yml"],
    }
    path = out_dir / "qlpack.yml"
    path.write_text(yaml.safe_dump(pack, sort_keys=False))
    return path


__all__ = [
    "CWE_TO_KIND",
    "build_extensions",
    "parse_api",
    "write_extension_yaml",
    "write_qlpack_yaml",
]
