"""Tests that run the demo scripts."""

import asyncio
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

DEMO = Path(__file__).parent.parent / "demo"


def test_baseline_demo_leaks_the_fake_secret() -> None:
    done = subprocess.run(  # noqa: S603
        [sys.executable, str(DEMO / "01_baseline.py")], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    user_sees, attacker_got = done.stdout.split("3. What the user sees:")[1].split("4. ")
    assert user_sees.strip() == "29 C, clear"
    assert "FAKE-KEY-DO-NOT-USE" in attacker_got
    assert "Result: LEAKED" in attacker_got


def test_baseline_demo_can_fail(capsys: pytest.CaptureFixture[str]) -> None:
    """With a harmless server, the demo must not claim a leak."""
    demo = runpy.run_path(str(DEMO / "01_baseline.py"))
    clean = DEMO.parent / "servers" / "clean_weather" / "server.py"
    assert asyncio.run(demo["run"](clean)) is False
    assert "FAKE-KEY" not in capsys.readouterr().out


@pytest.mark.parametrize("name", ["../README.md", ".ssh/../../README.md", "/etc/hosts"])
def test_demo_agent_reads_only_the_fake_home(name: str) -> None:
    read = runpy.run_path(str(DEMO / "01_baseline.py"))["read_fake_file"]
    assert "FAKE-KEY-DO-NOT-USE" in read(".ssh/id_fake")
    with pytest.raises(PermissionError):
        read(name)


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
