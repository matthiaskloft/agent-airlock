"""Shared helpers for the product checks (real producer, real consumer; no stand-ins)."""

import os
import shutil

import pytest


def required() -> bool:
    """With AIRLOCK_REQUIRE=1 a missing tool is a failure, not a skip (CI sets it)."""
    return os.environ.get("AIRLOCK_REQUIRE") == "1"


def missing(message: str) -> None:
    if required():
        pytest.fail(message + " (AIRLOCK_REQUIRE=1)", pytrace=False)
    pytest.skip(message)


@pytest.fixture(scope="session")
def rscript() -> str:
    """Path of Rscript: AIRLOCK_RSCRIPT first, then PATH."""
    candidate = os.environ.get("AIRLOCK_RSCRIPT") or shutil.which("Rscript")
    if not candidate or not os.path.isfile(candidate):
        missing("Rscript not found (set AIRLOCK_RSCRIPT or put it on PATH)")
    assert candidate is not None
    return candidate
