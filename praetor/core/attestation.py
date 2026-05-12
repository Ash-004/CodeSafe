"""cosign keyless attestation of the scan manifest.

Uses `cosign sign-blob --yes --bundle <out>.cosign.json <manifest>` (v3 API).
Old `--output-signature` / `--output-certificate` flags are deprecated.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from praetor.core.models import Finding, Manifest


def build_manifest(
    *,
    scan_id: str,
    findings: Iterable[Finding],
    inputs_hash: str = "",
    config_hash: str = "",
    model_versions: dict[str, str] | None = None,
    prompt_hashes: dict[str, str] | None = None,
    repo_url: str | None = None,
    repo_sha: str | None = None,
    duration_ms: int = 0,
) -> Manifest:
    findings = list(findings)
    # Sort by stable string repr → JSON deterministic regardless of input order.
    dumped = sorted(
        (f.model_dump() for f in findings),
        key=lambda d: (str(d.get("id", "")), str(d.get("cwe", ""))),
    )
    h_payload = json.dumps(dumped, sort_keys=True, default=str).encode("utf-8")
    findings_hash = hashlib.sha256(h_payload).hexdigest()
    return Manifest(
        scan_id=scan_id,
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        repo_url=repo_url,
        repo_sha=repo_sha,
        config_hash=config_hash or hashlib.sha256(b"").hexdigest(),
        model_versions=model_versions or {},
        prompt_hashes=prompt_hashes or {},
        inputs_hash=inputs_hash or hashlib.sha256(b"").hexdigest(),
        findings_hash=findings_hash,
        duration_ms=duration_ms,
    )


async def cosign_sign_blob(
    manifest_path: Path,
    bundle_out: Path | None = None,
    *,
    cosign_bin: str = "cosign",
    timeout_s: int = 300,
) -> Path:
    """Keyless sign. Requires `cosign` on PATH and OIDC ambient (CI) OR an interactive browser.

    Returns the bundle path. Raises RuntimeError on cosign failure.
    """
    if not shutil.which(cosign_bin):
        raise RuntimeError(f"{cosign_bin} not on PATH")
    bundle = bundle_out or manifest_path.with_suffix(manifest_path.suffix + ".cosign.json")
    cmd = [cosign_bin, "sign-blob", "--yes", "--bundle", str(bundle), str(manifest_path)]
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        _, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except TimeoutError as e:
        proc.kill()
        raise RuntimeError(f"cosign sign-blob timed out after {timeout_s}s") from e
    if proc.returncode != 0:
        raise RuntimeError(f"cosign sign-blob rc={proc.returncode}: {(stderr or b'').decode()[:500]}")
    return bundle


async def cosign_verify_blob(
    manifest_path: Path,
    bundle_path: Path,
    *,
    cosign_bin: str = "cosign",
    cert_identity_re: str = ".*",
    cert_issuer_re: str = ".*",
    timeout_s: int = 60,
) -> bool:
    if not shutil.which(cosign_bin):
        return False
    cmd = [
        cosign_bin, "verify-blob",
        "--bundle", str(bundle_path),
        "--certificate-identity-regexp", cert_identity_re,
        "--certificate-oidc-issuer-regexp", cert_issuer_re,
        str(manifest_path),
    ]
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        _, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except TimeoutError:
        proc.kill()
        return False
    return proc.returncode == 0


def write_manifest(manifest: Manifest, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest.model_dump(), sort_keys=True, indent=2) + "\n")
    return path


async def sign_findings(
    *,
    scan_id: str,
    findings: Iterable[Finding],
    out_dir: Path,
    model_versions: dict[str, str] | None = None,
    cosign_bin: str = "cosign",
    skip_signing: bool = False,
    **manifest_kw: Any,
) -> dict[str, Path]:
    """Build manifest, write it, sign with cosign (unless skip_signing). Return paths."""
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = build_manifest(
        scan_id=scan_id,
        findings=findings,
        model_versions=model_versions,
        **manifest_kw,
    )
    manifest_path = write_manifest(manifest, out_dir / "manifest.json")
    out: dict[str, Path] = {"manifest": manifest_path}
    if skip_signing:
        return out
    bundle = await cosign_sign_blob(manifest_path, cosign_bin=cosign_bin)
    out["bundle"] = bundle
    return out


__all__ = [
    "build_manifest",
    "write_manifest",
    "cosign_sign_blob",
    "cosign_verify_blob",
    "sign_findings",
]
