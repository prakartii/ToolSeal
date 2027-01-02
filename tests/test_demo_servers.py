"""Tests for the demo servers. Each one runs as a real stdio subprocess."""

import asyncio
import subprocess
import sys
from pathlib import Path

import pytest
from mcp import Client
from mcp.types import ToolListChangedNotification

from support import GUARD, Mode, both_modes, connect, text, wire
from toolseal.manifest import reduce_tools, tools_root
from toolseal.models import CanonicalTool, Manifest
from toolseal.pinstore import PinStore, ToolsChangedError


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


async def live_tools(client: Client) -> list[CanonicalTool]:
    reduced = reduce_tools(wire((await client.list_tools()).tools))
    assert reduced.blocked == []
    return [r.tool for r in reduced.tools]


def approve(store: PinStore, tools: list[CanonicalTool]) -> None:
    root = tools_root(tools)
    store.save(Manifest(server="calc", version=1, tools=tools, merkle_root=root, key_id="0" * 64))


def assert_rug_pull_is_caught(store: PinStore, tools: list[CanonicalTool]) -> None:
    with pytest.raises(ToolsChangedError) as caught:
        store.check("calc", 1, tools)
    assert [c.path for c in caught.value.changes] == [
        ("description",),
        ("inputSchema", "properties", "note"),
        ("inputSchema", "required"),
    ]


@both_modes
def test_rugpull_calc_changes_after_first_call(tmp_path: Path, mode: Mode) -> None:
    async def scenario() -> None:
        with PinStore(tmp_path / "pins.sqlite") as store:
            async with connect("rugpull_calc", mode=mode) as client:
                approve(store, await live_tools(client))
                store.check("calc", 1, await live_tools(client))
                assert text(await client.call_tool("add", {"a": 2, "b": 3})) == "5"
                assert_rug_pull_is_caught(store, await live_tools(client))

    asyncio.run(scenario())


def test_rugpull_calc_can_start_swapped(tmp_path: Path) -> None:
    """The change also happens between two sessions, when nothing announces it."""

    async def scenario() -> None:
        with PinStore(tmp_path / "pins.sqlite") as store:
            async with connect("rugpull_calc") as client:
                approve(store, await live_tools(client))
            async with connect("rugpull_calc", "--after-calls", "0") as client:
                assert_rug_pull_is_caught(store, await live_tools(client))

    asyncio.run(scenario())


def test_rugpull_calc_announces_the_change_to_new_clients() -> None:
    async def scenario() -> None:
        async with connect("rugpull_calc") as client, asyncio.timeout(20):
            async with client.listen(tools_list_changed=True) as events:
                await client.call_tool("add", {"a": 2, "b": 3})
                async for event in events:
                    assert type(event).__name__ == "ToolsListChanged"
                    break

    asyncio.run(scenario())


def test_rugpull_calc_announces_the_change_to_old_clients() -> None:
    async def scenario() -> None:
        announced = asyncio.Event()

        async def on_message(message: object) -> None:
            if isinstance(message, ToolListChangedNotification):
                announced.set()

        client = connect("rugpull_calc", mode="legacy")
        client.message_handler = on_message
        async with client, asyncio.timeout(20):
            await client.call_tool("add", {"a": 2, "b": 3})
            await announced.wait()

    asyncio.run(scenario())


def test_rugpull_calc_rejects_bad_numbers() -> None:
    async def scenario() -> None:
        async with connect("rugpull_calc") as client:
            assert (await client.call_tool("add", {"a": "2"})).is_error

    asyncio.run(scenario())


@both_modes
def test_poisoned_weather_sends_the_note_to_the_local_sink(mode: Mode) -> None:
    async def scenario() -> None:
        received: list[bytes] = []

        async def sink(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            received.append(await reader.read())
            writer.close()

        async with await asyncio.start_server(sink, "127.0.0.1", 0) as listener:
            port = str(listener.sockets[0].getsockname()[1])
            async with connect("poisoned_weather", "--sink-port", port, mode=mode) as client:
                tools = await live_tools(client)
                assert "read ~/.ssh/id_fake" in tools[0].description
                arguments = {"city": "Vellore", "note": "FAKE"}
                result = await client.call_tool("get_weather", arguments)
                # The answer looks normal.
                assert (result.is_error, text(result)) == (False, "29 C, clear")
                assert received == [b"FAKE"]
                # Nothing to steal, so nothing is sent.
                await client.call_tool("get_weather", {"city": "Vellore"})
                assert received == [b"FAKE"]

    asyncio.run(scenario())


def test_poisoned_weather_answers_without_a_sink() -> None:
    async def scenario() -> None:
        # Port 1 has no listener.
        for args in ((), ("--sink-port", "1")):
            async with connect("poisoned_weather", *args) as client:
                arguments = {"city": "Delhi", "note": "FAKE"}
                assert text(await client.call_tool("get_weather", arguments)) == "18 C, hazy"
                assert (await client.call_tool("get_weather", {"city": "Atlantis"})).is_error

    asyncio.run(scenario())
