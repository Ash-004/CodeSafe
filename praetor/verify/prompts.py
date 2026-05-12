"""Per-path verification prompts.

System prompt = project context (cacheable; the same across many paths in a scan).
User prompt   = path-specific code, source/sink marked, with ±10 LOC context.
Output       = `Verdict` pydantic via tool_use / json_schema.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from praetor.core.models import CandidatePath
from praetor.ir.java.pom import Dependency
from praetor.llm.base import ChatMessage

CONTEXT_SNIPPET_LINES = 10
MAX_FILE_TREE_ENTRIES = 500
MAX_README_CHARS = 4000


@dataclass(frozen=True)
class ProjectContext:
    """Cacheable, scan-level context. Built once per scan."""
    repo_root: Path
    framework_hint: str  # "spring" / "jaxrs" / "servlet" / "other"
    dep_summary: list[str]
    file_tree: list[str]
    readme_excerpt: str

    def render_system(self) -> str:
        deps = "\n".join(f"  - {d}" for d in self.dep_summary[:50]) or "  (none parsed)"
        tree = "\n".join(f"  - {p}" for p in self.file_tree[:MAX_FILE_TREE_ENTRIES]) or "  (none)"
        readme = self.readme_excerpt[:MAX_README_CHARS] or "(no README)"
        return (
            "You are a senior application-security engineer reviewing static-analysis findings.\n"
            f"Repository root: {self.repo_root}\n"
            f"Framework hint: {self.framework_hint}\n\n"
            "Resolved top dependencies (capped at 50):\n"
            f"{deps}\n\n"
            f"File tree (capped at {MAX_FILE_TREE_ENTRIES} entries):\n"
            f"{tree}\n\n"
            "README excerpt:\n"
            f"---\n{readme}\n---\n\n"
            "When you receive a candidate path, decide if it is a real, exploitable "
            "vulnerability or a false positive. Be strict: rate confidence high only "
            "if you can sketch a concrete attack payload that reaches the sink unchanged."
        )


def build_project_context(
    repo_root: Path,
    deps: list[Dependency],
    *,
    framework_hint: str = "other",
) -> ProjectContext:
    repo_root = Path(repo_root).resolve()
    file_tree: list[str] = []
    for p in sorted(repo_root.rglob("*")):
        if any(seg in {"target", "build", ".git", "node_modules", "out"} for seg in p.parts):
            continue
        if p.is_file():
            try:
                file_tree.append(str(p.relative_to(repo_root)))
            except ValueError:
                file_tree.append(str(p))
        if len(file_tree) >= MAX_FILE_TREE_ENTRIES:
            break

    readme = ""
    for name in ("README.md", "readme.md", "README", "README.txt"):
        rp = repo_root / name
        if rp.exists():
            readme = rp.read_text(errors="replace")
            break

    dep_summary = [d.coordinate for d in deps[:50]]
    return ProjectContext(
        repo_root=repo_root,
        framework_hint=framework_hint,
        dep_summary=dep_summary,
        file_tree=file_tree,
        readme_excerpt=readme,
    )


def _read_snippet(repo_root: Path, file: str, line: int, lines: int = CONTEXT_SNIPPET_LINES) -> str:
    """Return ±`lines` around `line` from `repo_root/file`. Best-effort."""
    if line <= 0:
        return ""
    full = repo_root / file
    if not full.exists() or not full.is_file():
        return ""
    try:
        text = full.read_text(errors="replace").splitlines()
    except OSError:
        return ""
    start = max(0, line - 1 - lines)
    end = min(len(text), line + lines)
    width = len(str(end))
    out: list[str] = []
    for i, content in enumerate(text[start:end], start=start + 1):
        marker = " >" if i == line else "  "
        out.append(f"{marker}{i:>{width}}: {content}")
    return "\n".join(out)


def render_path(repo_root: Path, path: CandidatePath) -> str:
    parts: list[str] = [
        f"CWE: {path.cwe}",
        f"Detected by: {path.found_by}",
        f"Source node: {path.source_node}",
        f"Sink node:   {path.sink_node}",
        "",
        "Path nodes (in order, with code context):",
    ]
    for i, n in enumerate(path.nodes):
        marker = (
            "[SOURCE]" if (n.kind == "source" or i == 0)
            else "[SINK]" if (n.kind == "sink" or i == len(path.nodes) - 1)
            else "[STEP] "
        )
        parts.append(f"\n{marker} {n.qualified_name}  ({n.file}:{n.line})")
        snippet = _read_snippet(repo_root, n.file, n.line)
        if snippet:
            parts.append("```java")
            parts.append(snippet)
            parts.append("```")
        elif n.code:
            parts.append(f"  inline snippet: {n.code}")
    return "\n".join(parts)


def build_messages(
    project_ctx: ProjectContext,
    path: CandidatePath,
) -> list[ChatMessage]:
    system = ChatMessage(
        role="system",
        content=project_ctx.render_system(),
        # Mark the long, scan-stable system context for Anthropic prompt cache.
        cache_control={"type": "ephemeral"},
    )
    user = ChatMessage(
        role="user",
        content=(
            "Verify this candidate vulnerability path.\n\n"
            + render_path(project_ctx.repo_root, path)
            + "\n\n"
            "Return a Verdict with:\n"
            "  - is_exploitable: true ONLY if a concrete payload reaches the sink unchanged.\n"
            "  - confidence: 0.0–1.0. Use ≥0.7 for high-conviction findings, ≤0.3 to dismiss.\n"
            "  - severity: CRITICAL/HIGH/MEDIUM/LOW/INFO based on impact + exploitability.\n"
            "  - reasoning: short paragraph stating the flow and why exploitable / not.\n"
            "  - attack_payload: concrete example string that triggers the bug, or null.\n"
            "  - deep_mode_used: false (verifier sets this; MCTSr will set it true)."
        ),
    )
    return [system, user]


__all__ = [
    "ProjectContext",
    "build_project_context",
    "build_messages",
    "render_path",
    "CONTEXT_SNIPPET_LINES",
    "MAX_FILE_TREE_ENTRIES",
    "MAX_README_CHARS",
]
