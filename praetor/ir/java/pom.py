"""pom.xml dependency extraction (parent + dependencyManagement chains)."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

NS = {"m": "http://maven.apache.org/POM/4.0.0"}


@dataclass(frozen=True)
class Dependency:
    group: str
    artifact: str
    version: str | None = None
    scope: str = "compile"

    @property
    def coordinate(self) -> str:
        v = self.version or "unknown"
        return f"{self.group}:{self.artifact}:{v}"


def _t(elem: ET.Element | None, tag: str) -> str | None:
    if elem is None:
        return None
    child = elem.find(f"m:{tag}", NS)
    if child is None:
        child = elem.find(tag)
    return child.text.strip() if (child is not None and child.text) else None


def _ns_find(elem: ET.Element, tag: str) -> ET.Element | None:
    found = elem.find(f"m:{tag}", NS)
    return found if found is not None else elem.find(tag)


def _properties(root: ET.Element) -> dict[str, str]:
    out: dict[str, str] = {}
    props = _ns_find(root, "properties")
    if props is None:
        return out
    for child in list(props):
        tag = child.tag.split("}", 1)[-1]
        if child.text:
            out[tag] = child.text.strip()
    return out


def _resolve(value: str | None, props: dict[str, str], depth: int = 5) -> str | None:
    if value is None or "${" not in value:
        return value
    if depth <= 0:
        return value
    return re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), value)


def _dep_from_elem(dep: ET.Element, props: dict[str, str]) -> Dependency | None:
    g = _resolve(_t(dep, "groupId"), props)
    a = _resolve(_t(dep, "artifactId"), props)
    v = _resolve(_t(dep, "version"), props)
    scope = _resolve(_t(dep, "scope"), props) or "compile"
    if not g or not a:
        return None
    return Dependency(group=g, artifact=a, version=v, scope=scope)


def _dependency_management(root: ET.Element, props: dict[str, str]) -> dict[tuple[str, str], str]:
    out: dict[tuple[str, str], str] = {}
    dm = _ns_find(root, "dependencyManagement")
    if dm is None:
        return out
    deps = _ns_find(dm, "dependencies")
    if deps is None:
        return out
    for dep in list(deps):
        d = _dep_from_elem(dep, props)
        if d and d.version:
            out[(d.group, d.artifact)] = d.version
    return out


def parse_pom(pom_path: Path) -> list[Dependency]:
    """Parse a single pom.xml; resolve versions via local depMgmt + parent chain (recursive on file path)."""
    pom_path = Path(pom_path).resolve()
    if not pom_path.exists():
        return []
    tree = ET.parse(pom_path)
    root = tree.getroot()
    props = _properties(root)
    parent_dm: dict[tuple[str, str], str] = {}

    parent = _ns_find(root, "parent")
    if parent is not None:
        rel_path = _t(parent, "relativePath") or "../pom.xml"
        parent_pom = (pom_path.parent / rel_path).resolve()
        if parent_pom.is_dir():
            parent_pom = parent_pom / "pom.xml"
        if parent_pom.exists():
            try:
                parent_tree = ET.parse(parent_pom)
                parent_root = parent_tree.getroot()
                parent_props = _properties(parent_root)
                # parent overlays our props (child wins)
                merged = {**parent_props, **props}
                props = merged
                parent_dm = _dependency_management(parent_root, props)
            except ET.ParseError:
                pass

    dm = {**parent_dm, **_dependency_management(root, props)}

    out: list[Dependency] = []
    deps_root = _ns_find(root, "dependencies")
    if deps_root is None:
        return out
    for dep in list(deps_root):
        d = _dep_from_elem(dep, props)
        if d is None:
            continue
        if d.version is None:
            d = Dependency(d.group, d.artifact, dm.get((d.group, d.artifact)), d.scope)
        out.append(d)
    return out


def find_poms(repo_root: Path) -> list[Path]:
    return sorted(p for p in Path(repo_root).rglob("pom.xml") if "target" not in p.parts)


def parse_repo(repo_root: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    seen: set[tuple[str, str, str]] = set()
    for pom in find_poms(repo_root):
        for d in parse_pom(pom):
            key = (d.group, d.artifact, d.version or "")
            if key in seen:
                continue
            seen.add(key)
            deps.append(d)
    return deps


__all__ = ["Dependency", "parse_pom", "parse_repo", "find_poms"]
