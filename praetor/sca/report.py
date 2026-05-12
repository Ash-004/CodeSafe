"""Map OSVHit → Finding (presence-only SCA)."""
from __future__ import annotations

import hashlib

from praetor.core.models import (
    CandidatePath,
    Finding,
    Location,
    PathNode,
    Verdict,
)
from praetor.ir.java.pom import Dependency
from praetor.sca.osv_client import OSVHit


def finding_id(dep: Dependency, hit: OSVHit) -> str:
    raw = f"sca:{dep.coordinate}:{hit.osv_id}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def severity_str(label: str) -> str:
    label = (label or "INFO").upper()
    return label if label in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} else "INFO"


def cwe_for(hit: OSVHit) -> str:
    if hit.cwes:
        return hit.cwes[0]
    # OSV records without CWE → generic vulnerable-dep CWE
    return "CWE-1395"  # "Dependency on Vulnerable Third-Party Component"


def to_finding(
    dep: Dependency,
    hit: OSVHit,
    pom_path: str = "pom.xml",
) -> Finding:
    sev = severity_str(hit.severity_label)
    return Finding(
        id=finding_id(dep, hit),
        cwe=cwe_for(hit),
        title=f"{hit.osv_id}: {hit.summary[:100]}",
        severity=sev,  # type: ignore[arg-type]
        confidence=1.0,
        location=Location(file=pom_path, line=1),
        path=CandidatePath(
            cwe=cwe_for(hit),
            source_node=dep.coordinate,
            sink_node=hit.osv_id,
            nodes=[
                PathNode(
                    file=pom_path,
                    line=1,
                    qualified_name=dep.coordinate,
                    code=None,
                    kind="sink",
                )
            ],
            found_by="bfs-fallback",
        ),
        verdict=Verdict(
            is_exploitable=True,  # presence == vulnerable; verifier can override
            confidence=1.0,
            severity=sev,  # type: ignore[arg-type]
            reasoning=(
                f"Dependency {dep.coordinate} is affected by {hit.osv_id}. "
                f"Aliases: {', '.join(hit.aliases) or 'none'}. "
                f"Fixed in: {', '.join(hit.fixed_in) or 'unknown'}."
            ),
            attack_payload=None,
            deep_mode_used=False,
        ),
        scanner="praetor.sca",
    )


def hits_to_findings(
    hits_by_coord: dict[str, list[OSVHit]],
    deps_by_coord: dict[str, Dependency],
    pom_path: str = "pom.xml",
) -> list[Finding]:
    out: list[Finding] = []
    for coord, hits in hits_by_coord.items():
        dep = deps_by_coord.get(coord)
        if not dep:
            continue
        for h in hits:
            out.append(to_finding(dep, h, pom_path=pom_path))
    return out


__all__ = ["to_finding", "hits_to_findings", "finding_id", "severity_str", "cwe_for"]
