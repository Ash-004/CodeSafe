"""GitHub App helpers — signature verify, event parsing, JWT, should_process."""
from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from praetor.server.github_app import (
    GhWebhookEvent,
    app_jwt,
    parse_event,
    should_process,
    verify_signature,
)


def test_verify_signature_pass() -> None:
    secret = "topsecret"
    body = b"{\"x\":1}"
    sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert verify_signature(secret, body, sig)


def test_verify_signature_reject_bad_prefix() -> None:
    assert not verify_signature("k", b"x", "sha1=abc")


def test_verify_signature_reject_none() -> None:
    assert not verify_signature("k", b"x", None)


def test_verify_signature_constant_time() -> None:
    secret = "s"
    body = b"hello"
    real = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    almost = real[:-1] + ("a" if real[-1] != "a" else "b")
    assert verify_signature(secret, body, real)
    assert not verify_signature(secret, body, almost)


def test_parse_event_pr_opened() -> None:
    headers = {"X-GitHub-Event": "pull_request"}
    payload = {
        "action": "opened",
        "installation": {"id": 42},
        "repository": {"full_name": "octo/cat"},
        "pull_request": {"number": 7, "head": {"sha": "abc"}, "base": {"sha": "def"}},
        "sender": {"login": "octocat"},
    }
    ev = parse_event(headers, payload)
    assert ev.event == "pull_request"
    assert ev.action == "opened"
    assert ev.installation_id == 42
    assert ev.repo_full_name == "octo/cat"
    assert ev.pr_number == 7
    assert ev.head_sha == "abc"


def test_should_process_filters() -> None:
    def ev(event: str, action: str | None) -> GhWebhookEvent:
        return GhWebhookEvent(event=event, action=action, installation_id=1, repo_full_name="x/y", pr_number=1, head_sha="a", base_sha="b", sender="me", raw={})
    assert should_process(ev("pull_request", "opened"))
    assert should_process(ev("pull_request", "synchronize"))
    assert should_process(ev("pull_request", "reopened"))
    assert not should_process(ev("pull_request", "closed"))
    assert should_process(ev("check_run", "rerequested"))
    assert not should_process(ev("push", None))


def test_app_jwt_round_trip() -> None:
    # Generate an RSA key for the test
    cryptography = pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    token = app_jwt("12345", pem)
    assert token.count(".") == 2

    import jwt as _jwt
    payload = _jwt.decode(
        token,
        key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode(),
        algorithms=["RS256"],
    )
    assert payload["iss"] == "12345"
    assert payload["exp"] > payload["iat"]
