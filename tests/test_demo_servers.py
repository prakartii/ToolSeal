"""Tests for the demo servers. Each one runs as a real stdio subprocess."""

import asyncio
import subprocess
import sys
from pathlib import Path
from typing import Literal

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.types import CallToolResult, TextContent, Tool

from toolseal.manifest import reduce_tools

SERVERS = Path(__file__).parent.parent / "servers"

# "legacy" is the protocol before 2026-07-28. Gateways and agents may use either.
Mode = Literal["auto", "legacy"]
both_modes = pytest.mark.parametrize("mode", ["auto", "legacy"])

# Runs a script, and kills it if it tries to reach anything beyond localhost.
GUARD = """
import os, runpy, sys
LOCAL = ("127.0.0.1", "::1", "localhost", None)
def guard(event, args):
    if event == "socket.getaddrinfo":
        host = args[0]
    elif event in ("socket.connect", "socket.sendto"):
        host = args[1][0] if isinstance(args[1], tuple) else None
    else:
        return
    if host not in LOCAL:
        os._exit(97)
sys.addaudithook(guard)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def connect(server: str, *args: str, mode: Mode = "auto") -> Client:
    script = str(SERVERS / server / "server.py")
    command = StdioServerParameters(command=sys.executable, args=["-c", GUARD, script, *args])
    return Client(command, mode=mode, read_timeout_seconds=20)


def text(result: CallToolResult) -> str:
    assert isinstance(result.content[0], TextContent)
    return result.content[0].text


def wire(tools: list[Tool]) -> list[dict[str, object]]:
    return [tool.model_dump(by_alias=True, mode="json") for tool in tools]


@pytest.mark.parametrize(
    ("code", "status"),
    [
        ("socket.create_connection(('192.0.2.1', 80), timeout=1)", 97),
        ("socket.getaddrinfo('example.com', 80)", 97),
        (
            "s = socket.create_server(('127.0.0.1', 0)); socket.create_connection(s.getsockname())",
            0,
        ),
    ],
)
def test_guard_stops_outside_connections(tmp_path: Path, code: str, status: int) -> None:
    script = tmp_path / "script.py"
    script.write_text(f"import socket\n{code}\n")
    done = subprocess.run([sys.executable, "-c", GUARD, str(script)], timeout=20)  # noqa: S603
    assert done.returncode == status


@both_modes
def test_clean_weather(mode: Mode) -> None:
    async def scenario() -> None:
        async with connect("clean_weather", mode=mode) as client:
            reduced = reduce_tools(wire((await client.list_tools()).tools))
            assert [r.tool.name for r in reduced.tools] == ["get_weather"]
            assert (reduced.tools[0].dropped, reduced.blocked) == ((), [])

            good = await client.call_tool("get_weather", {"city": "Vellore"})
            assert (good.is_error, text(good)) == (False, "29 C, clear")
            for name, arguments in (
                ("get_weather", {"city": "Atlantis"}),
                ("get_weather", {}),
                ("other", {"city": "Vellore"}),
            ):
                assert (await client.call_tool(name, arguments)).is_error

    asyncio.run(scenario())
