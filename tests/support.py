"""Helpers for tests that run the demo servers as real stdio subprocesses."""

import sys
from pathlib import Path
from typing import Literal

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.types import CallToolResult, TextContent, Tool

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


def server_command(server: str, *args: str) -> StdioServerParameters:
    script = str(SERVERS / server / "server.py")
    return StdioServerParameters(command=sys.executable, args=["-c", GUARD, script, *args])


def connect(server: str, *args: str, mode: Mode = "auto") -> Client:
    return Client(server_command(server, *args), mode=mode, read_timeout_seconds=20)


def text(result: CallToolResult) -> str:
    assert isinstance(result.content[0], TextContent)
    return result.content[0].text


def wire(tools: list[Tool]) -> list[dict[str, object]]:
    return [tool.model_dump(by_alias=True, mode="json") for tool in tools]
