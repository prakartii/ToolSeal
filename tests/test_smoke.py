"""Smoke test so `make test` has something to run."""

import toolseal


def test_version_is_set() -> None:
    assert toolseal.__version__
