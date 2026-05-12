"""tenacity decorators shared by every provider call."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypeVar

from tenacity import (
    AsyncRetrying,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from praetor.llm.base import RateLimitError

T = TypeVar("T")


def make_retrying() -> AsyncRetrying:
    """Standard retrying policy: wait 2..30s exp, 5 attempts, on RateLimitError."""
    return AsyncRetrying(
        wait=wait_exponential(multiplier=2, max=30),
        stop=stop_after_attempt(5),
        retry=retry_if_exception_type(RateLimitError),
        reraise=True,
    )


def with_retry(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap an async fn with the standard retry policy."""
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        async for attempt in make_retrying():
            with attempt:
                return await fn(*args, **kwargs)
    wrapper.__name__ = getattr(fn, "__name__", "wrapped")
    return wrapper


__all__ = ["make_retrying", "with_retry"]
