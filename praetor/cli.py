"""Praetor CLI — click groups: scan, serve, init, version."""
from __future__ import annotations

import sys
from pathlib import Path

import click

from praetor import __version__


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="praetor")
def cli() -> None:
    """Praetor: LLM-driven SAST."""


@cli.command("scan")
@click.argument("path", type=click.Path(exists=True, file_okay=False, dir_okay=True, path_type=Path), required=False)
@click.option("--config", "-c", type=click.Path(exists=True, dir_okay=False, path_type=Path), help="Path to praetor.yaml")
@click.option("--output", "-o", type=click.Path(dir_okay=False, path_type=Path), help="Output SARIF file")
@click.option("--deep-mode", is_flag=True, help="Enable MCTSr deep verification")
@click.option("--no-cache", is_flag=True, help="Bypass LLM response cache")
def scan_cmd(path: Path | None, config: Path | None, output: Path | None, deep_mode: bool, no_cache: bool) -> None:
    """Scan a repository."""
    click.echo(f"[stub] scan path={path} config={config} output={output} deep_mode={deep_mode} no_cache={no_cache}")
    sys.exit(0)


@cli.command("serve")
@click.option("--host", default="0.0.0.0", show_default=True)
@click.option("--port", default=8080, show_default=True, type=int)
@click.option("--config", "-c", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def serve_cmd(host: str, port: int, config: Path | None) -> None:
    """Run the Praetor server (FastAPI + GitHub App webhook)."""
    click.echo(f"[stub] serve host={host} port={port} config={config}")
    sys.exit(0)


@cli.command("init")
@click.argument("dest", type=click.Path(file_okay=False, dir_okay=True, path_type=Path), default=Path("."))
def init_cmd(dest: Path) -> None:
    """Write a starter praetor.yaml in DEST."""
    click.echo(f"[stub] init dest={dest}")
    sys.exit(0)


@cli.command("version")
def version_cmd() -> None:
    """Print Praetor version."""
    click.echo(f"praetor {__version__}")


if __name__ == "__main__":
    cli()
