"""Shared set-up for every test."""

import os
from collections.abc import Iterator

import pytest


@pytest.fixture(autouse=True, scope="session")
def _no_outer_git() -> Iterator[None]:
    """Run git in a test's own repository, never in the one whose hook runs the tests.

    A git hook exports variables such as GIT_DIR and GIT_INDEX_FILE. A test that runs git in a
    temporary folder would otherwise act on the outer repository: in a linked worktree,
    `git init` re-initialised the shared repository as bare (core.bare = true).
    """
    with pytest.MonkeyPatch.context() as patch:
        for name in list(os.environ):
            if name.startswith("GIT_"):
                patch.delenv(name)
        yield


@pytest.fixture(autouse=True)
def _no_ready_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """The wait for the agent instance's boot script does not sleep in tests."""
    from agent_airlock.hosts import windows

    monkeypatch.setattr(windows, "PAUSE", lambda _seconds: None)


@pytest.fixture
def approvals_without_preview(monkeypatch: pytest.MonkeyPatch) -> None:
    """For the tests of approvals and runs themselves: they write approvals without a preview
    of the commit, which the ledger refuses. That rule has its own tests (test_preview.py)."""
    from agent_airlock import ledger

    monkeypatch.setattr(ledger, "find_preview", lambda _entries, approval: approval)
