"""GitHub App webhook + JWT + installation token.

No PATs. Standard 2026 pattern: JWT signed with App private key → exchanges for an
installation access token per webhook event.
"""
from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Any

import httpx


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    """Validate X-Hub-Signature-256."""
    if not header or not header.startswith("sha256="):
        return False
    mac = hmac.new(secret.encode("utf-8"), msg=body, digestmod=hashlib.sha256)
    expected = "sha256=" + mac.hexdigest()
    return hmac.compare_digest(expected, header)


@dataclass(frozen=True)
class GhWebhookEvent:
    event: str             # e.g. "pull_request" / "check_run"
    action: str | None
    installation_id: int | None
    repo_full_name: str
    pr_number: int | None
    head_sha: str | None
    base_sha: str | None
    sender: str
    raw: dict[str, Any]


def parse_event(headers: dict[str, str], payload: dict[str, Any]) -> GhWebhookEvent:
    event = headers.get("X-GitHub-Event", "") or headers.get("x-github-event", "")
    inst = payload.get("installation") or {}
    repo = payload.get("repository") or {}
    pr = payload.get("pull_request") or {}
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    return GhWebhookEvent(
        event=event,
        action=payload.get("action"),
        installation_id=inst.get("id"),
        repo_full_name=str(repo.get("full_name", "")),
        pr_number=pr.get("number"),
        head_sha=head.get("sha"),
        base_sha=base.get("sha"),
        sender=(payload.get("sender") or {}).get("login", ""),
        raw=payload,
    )


def app_jwt(app_id: str, private_key_pem: str, *, iat: int | None = None, ttl_s: int = 540) -> str:
    """Mint a short-lived (max 10min) JWT for GH App authentication."""
    try:
        import jwt as _jwt
    except ImportError as e:
        raise RuntimeError("pyjwt[crypto] not installed; pip install 'praetor[server]'") from e
    now = iat or int(time.time())
    payload = {"iat": now - 60, "exp": now + ttl_s, "iss": str(app_id)}
    return _jwt.encode(payload, private_key_pem, algorithm="RS256")


async def installation_token(
    app_id: str,
    private_key_pem: str,
    installation_id: int,
    *,
    api_base: str = "https://api.github.com",
    client: httpx.AsyncClient | None = None,
) -> str:
    """Exchange App JWT → installation access token."""
    token = app_jwt(app_id, private_key_pem)
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    own_client = client is None
    c = client or httpx.AsyncClient(timeout=30)
    try:
        r = await c.post(
            f"{api_base}/app/installations/{installation_id}/access_tokens",
            headers=headers,
        )
        if r.status_code >= 400:
            raise RuntimeError(f"installation token rc={r.status_code}: {r.text[:200]}")
        return str(r.json().get("token", ""))
    finally:
        if own_client:
            await c.aclose()


def should_process(event: GhWebhookEvent) -> bool:
    if event.event == "pull_request" and event.action in {"opened", "synchronize", "reopened"}:
        return True
    if event.event == "check_run" and event.action == "rerequested":
        return True
    return False


__all__ = [
    "verify_signature",
    "parse_event",
    "app_jwt",
    "installation_token",
    "should_process",
    "GhWebhookEvent",
]
