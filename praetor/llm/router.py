"""Parse `provider:model` route strings and instantiate providers."""
from __future__ import annotations

from typing import Any

from praetor.llm.base import LLMProvider

_REGISTRY: dict[str, type[LLMProvider]] = {}


def register(name: str) -> Any:
    def deco(cls: type[LLMProvider]) -> type[LLMProvider]:
        _REGISTRY[name] = cls
        return cls
    return deco


def parse_route(route: str) -> tuple[str, str]:
    """`anthropic:claude-opus-4-7` → (`anthropic`, `claude-opus-4-7`)."""
    if ":" not in route:
        raise ValueError(f"Route must be `provider:model`, got {route!r}")
    provider, _, model = route.partition(":")
    if not provider or not model:
        raise ValueError(f"Empty provider or model in {route!r}")
    return provider.strip(), model.strip()


def make_provider(route: str, **kwargs: Any) -> LLMProvider:
    """Construct a provider instance from a route string."""
    # Side-effect import: registers all built-in providers.
    import praetor.llm.providers  # noqa: F401

    provider_name, model = parse_route(route)
    if provider_name not in _REGISTRY:
        raise KeyError(f"Unknown provider {provider_name!r}; registered: {sorted(_REGISTRY)}")
    return _REGISTRY[provider_name](model=model, **kwargs)


def registered_providers() -> list[str]:
    """Names of all currently-registered providers."""
    import praetor.llm.providers  # noqa: F401
    return sorted(_REGISTRY)


__all__ = ["register", "parse_route", "make_provider", "registered_providers"]
