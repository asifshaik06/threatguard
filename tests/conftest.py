"""Shared pytest fixtures across unit and integration suites."""

import pytest

from backend.security import write_rate_limiter


@pytest.fixture(autouse=True)
def _reset_write_rate_limiter_between_tests():
    """Clear the global per-IP write rate limiter so independent tests never hit 429."""
    write_rate_limiter.clear()
    yield
    write_rate_limiter.clear()
