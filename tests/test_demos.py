"""Tests that run the demo scripts."""

import asyncio
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

DEMO = Path(__file__).parent.parent / "demo"


def test_rug_pull_demo_shows_the_block() -> None:
    done = subprocess.run(  # noqa: S603
        [sys.executable, str(DEMO / "03_rugpull.py")], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    assert "agent calls add(2, 3) -> 5" in done.stdout
    assert "field 'description' changed: 'Add two numbers.' -> " in done.stdout
    assert "Result: BLOCKED" in done.stdout


def test_rug_pull_demo_can_fail(capsys: pytest.CaptureFixture[str]) -> None:
    """With a server that never swaps its tool, the demo must not claim a block."""
    demo = runpy.run_path(str(DEMO / "03_rugpull.py"))
    assert asyncio.run(demo["run"](after_calls=99)) is False
    assert "Blocked by ToolSeal" not in capsys.readouterr().out
