"""Vertex AI provider via google-genai SDK with service-account credentials."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from praetor.llm.base import ProviderError
from praetor.llm.providers.gemini import GeminiProvider
from praetor.llm.router import register


@register("vertex")
class VertexProvider(GeminiProvider):
    """Same API surface as GeminiProvider; auth via service-account."""

    name = "vertex"

    def __init__(
        self,
        model: str,
        client: Any = None,
        project: str | None = None,
        location: str | None = None,
        credentials_path: str | Path | None = None,
    ) -> None:
        self.model = model
        if client is not None:
            self._client = client
            return
        try:
            from google import genai
            from google.oauth2 import service_account
        except ImportError as e:
            raise ProviderError(
                "google-genai or google-auth not installed; pip install 'praetor[llm]'"
            ) from e
        creds = None
        cred_path = (
            str(credentials_path)
            if credentials_path is not None
            else os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
        )
        if cred_path:
            creds = service_account.Credentials.from_service_account_file(
                cred_path,
                scopes=["https://www.googleapis.com/auth/cloud-platform"],
            )
        self._client = genai.Client(
            vertexai=True,
            project=project or os.environ.get("VERTEX_PROJECT"),
            location=location or os.environ.get("VERTEX_LOCATION", "us-central1"),
            credentials=creds,
        )
