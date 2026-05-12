"""Gradle dependency extraction — regex first, gradle-CLI fallback."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from praetor.ir.java.pom import Dependency

# implementation 'group:artifact:version'   — single quotes
# implementation "group:artifact:version"   — double
# implementation("group:artifact:version")  — paren
_DEP_RE = re.compile(
    r"""(?xi)
    \b(?:implementation|api|compileonly|runtimeonly|testimplementation|testruntimeonly|annotationprocessor)
    [\s(]+["']
    ([\w.-]+):([\w.-]+)(?::([\w.\-+]+))?
    ["']
    """
)


def parse_build_file(path: Path) -> list[Dependency]:
    if not path.exists():
        return []
    text = path.read_text(errors="replace")
    out: list[Dependency] = []
    seen: set[tuple[str, str, str]] = set()
    for g, a, v in _DEP_RE.findall(text):
        key = (g, a, v or "")
        if key in seen:
            continue
        seen.add(key)
        out.append(Dependency(group=g, artifact=a, version=v or None, scope="compile"))
    return out


def find_gradle_files(repo_root: Path) -> list[Path]:
    out: list[Path] = []
    for name in ("build.gradle", "build.gradle.kts"):
        out.extend(p for p in Path(repo_root).rglob(name) if "build" not in p.parts)
    return sorted(out)


def parse_repo(repo_root: Path) -> list[Dependency]:
    out: list[Dependency] = []
    seen: set[tuple[str, str, str]] = set()
    for f in find_gradle_files(repo_root):
        for d in parse_build_file(f):
            key = (d.group, d.artifact, d.version or "")
            if key in seen:
                continue
            seen.add(key)
            out.append(d)
    return out


def parse_via_gradle_cli(repo_root: Path, configuration: str = "runtimeClasspath", timeout_s: int = 60) -> list[Dependency]:
    """Fallback: run `gradle :dependencies --configuration <cfg>` and parse output."""
    try:
        proc = subprocess.run(
            ["gradle", "-q", ":dependencies", "--configuration", configuration],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []
    out: list[Dependency] = []
    seen: set[tuple[str, str, str]] = set()
    # Lines like:    +--- group:artifact:version
    line_re = re.compile(r"[\\\\\\+|\-\s]+([\w.-]+):([\w.-]+):([\w.\-+]+)")
    for raw in (proc.stdout or "").splitlines():
        m = line_re.match(raw)
        if not m:
            continue
        g, a, v = m.group(1), m.group(2), m.group(3)
        key = (g, a, v)
        if key in seen:
            continue
        seen.add(key)
        out.append(Dependency(g, a, v, "compile"))
    return out


__all__ = ["parse_build_file", "find_gradle_files", "parse_repo", "parse_via_gradle_cli"]
