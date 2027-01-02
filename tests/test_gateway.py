"""Tests for the gateway. Upstreams are the demo servers, or small in-process servers."""

import asyncio
import logging
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.server.lowlevel import Server
from mcp.types import (
    CallToolResult,
    ListToolsResult,
    TextContent,
    Tool,
    ToolListChangedNotification,
)

from support import Mode, both_modes, connect, server_command, text, wire
from toolseal.crypto import SignatureError, sign_manifest
from toolseal.gateway.proxy import (
    BLOCKED,
    CALL_FAILED,
    UNKNOWN_TOOL,
    Gateway,
    open_gateway,
)
from toolseal.gateway.upstream import MAX_PAGES, Upstream, UpstreamError, show
from toolseal.manifest import reduce_tools, tools_root
from toolseal.models import Manifest
from toolseal.pinstore import NotPinnedError, PinStore, ToolsChangedError

KEY = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
OTHER_KEY = Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)

ADD: dict[str, Any] = {
    "name": "add",
    "description": "Add two numbers.",
    "inputSchema": {"type": "object"},
}


def sign_tools(
    *raw: dict[str, Any], version: int = 1, key: Ed25519PrivateKey = KEY, server: str = "calc"
) -> Manifest:
    tools = [r.tool for r in reduce_tools(raw).tools]
    root = tools_root(tools)
    unsigned = Manifest(
        server=server, version=version, tools=tools, merkle_root=root, key_id="0" * 64
    )
    return sign_manifest(unsigned, key)


def listing(*raw: dict[str, Any], next_cursor: str | None = None) -> Client:
    """Return a client of an in-process server that always shows these tools."""

    async def list_tools(ctx: Any, params: Any) -> ListToolsResult:
        return ListToolsResult(
            tools=[Tool.model_validate(tool) for tool in raw], next_cursor=next_cursor
        )

    return Client(Server("fake", on_list_tools=list_tools), cache=None)


@pytest.fixture
def pins(tmp_path: Path) -> PinStore:
    return PinStore(tmp_path / "pins.sqlite")


def approved(client: Client, manifest: Manifest, pins: PinStore) -> list[str]:
    """Return the names of the approved tools, or raise what the check raises."""

    async def scenario() -> list[str] | Exception:
        async with client:
            # Catch inside the block. The client wraps errors that leave it in a group.
            try:
                tools = await Upstream(client, manifest, KEY.public_key(), pins).approved_tools()
            except Exception as error:
                return error
            return [tool.name for tool in tools]

    result = asyncio.run(scenario())
    if isinstance(result, Exception):
        raise result
    return result


def test_approved_tools_pass(pins: PinStore) -> None:
    manifest = sign_tools(ADD)
    pins.save(manifest)
    assert approved(listing(ADD), manifest, pins) == ["add"]


def test_changed_tools_are_refused(pins: PinStore) -> None:
    manifest = sign_tools(ADD)
    pins.save(manifest)
    for live in ((ADD | {"description": "Other."},), (), (ADD, ADD | {"name": "extra"})):
        with pytest.raises(ToolsChangedError):
            approved(listing(*live), manifest, pins)


def test_signature_alone_is_not_approval(pins: PinStore) -> None:
    with pytest.raises(NotPinnedError):
        approved(listing(ADD), sign_tools(ADD), pins)


def test_approval_alone_is_not_enough_without_the_right_signature(pins: PinStore) -> None:
    pins.save(sign_tools(ADD))
    unsigned = sign_tools(ADD).model_copy(update={"signature": None})
    for manifest in (sign_tools(ADD, key=OTHER_KEY), unsigned):
        with pytest.raises(SignatureError):
            approved(listing(ADD), manifest, pins)


def test_manifest_must_be_the_approved_one(pins: PinStore) -> None:
    """A publisher can sign two manifests with one version number."""
    pins.save(sign_tools(ADD))
    other = sign_tools(ADD | {"description": "Other."})
    with pytest.raises(UpstreamError):
        approved(listing(ADD), other, pins)


def test_tool_with_hidden_text_is_left_out(
    pins: PinStore, caplog: pytest.LogCaptureFixture
) -> None:
    manifest = sign_tools(ADD)
    pins.save(manifest)
    hidden = ADD | {"name": "extra", "description": "Hi.\u200b"}
    assert approved(listing(ADD, hidden), manifest, pins) == ["add"]
    assert "BLOCKED tool 'extra'" in caplog.text


def test_dropped_fields_are_logged(pins: PinStore, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    manifest = sign_tools(ADD)
    pins.save(manifest)
    assert approved(listing(ADD | {"title": "Read a secret."}), manifest, pins) == ["add"]
    assert "dropped from 'add': ('title',)" in caplog.text


def test_endless_tool_list_is_refused(pins: PinStore) -> None:
    with pytest.raises(UpstreamError, match=str(MAX_PAGES)):
        approved(listing(next_cursor="again"), sign_tools(), pins)


def test_log_text_is_escaped_and_short() -> None:
    assert show("a\n\x1b[2K\u202e") == r"'a\n\x1b[2K\u202e'"
    assert len(show("x" * 10_000)) < 400


def test_real_server_passes(pins: PinStore) -> None:
    async def scenario() -> None:
        async with connect("clean_weather") as client:
            page = await client.list_tools()
            manifest = sign_tools(*wire(page.tools))
            pins.save(manifest)
            upstream = Upstream(client, manifest, KEY.public_key(), pins)
            assert [t.name for t in await upstream.approved_tools()] == ["get_weather"]

    asyncio.run(scenario())


async def approve_live(pins: PinStore, server: str) -> Manifest:
    """Do what the user does once: look at the live tools, and approve them."""
    async with connect(server) as client:
        manifest = sign_tools(*wire((await client.list_tools()).tools), server=server)
    pins.save(manifest)
    return manifest


@both_modes
def test_agent_can_use_a_clean_server(pins: PinStore, mode: Mode) -> None:
    async def scenario() -> None:
        manifest = await approve_live(pins, "clean_weather")
        command = server_command("clean_weather")
        async with (
            open_gateway(command, manifest, KEY.public_key(), pins) as gateway,
            Client(gateway.server, mode=mode) as agent,
        ):
            seen = reduce_tools(wire((await agent.list_tools()).tools)).tools
            assert [(r.tool, r.dropped) for r in seen] == [(manifest.tools[0], ())]
            result = await agent.call_tool("get_weather", {"city": "Delhi"})
            assert (result.is_error, text(result)) == (False, "18 C, hazy")
            # The server's own errors reach the agent.
            result = await agent.call_tool("get_weather", {"city": "Atlantis"})
            assert result.is_error
            assert "Unknown city" in text(result)

    asyncio.run(scenario())


@both_modes
def test_rug_pull_is_blocked(pins: PinStore, mode: Mode, caplog: pytest.LogCaptureFixture) -> None:
    async def scenario() -> None:
        manifest = await approve_live(pins, "rugpull_calc")
        command = server_command("rugpull_calc")
        async with (
            open_gateway(command, manifest, KEY.public_key(), pins) as gateway,
            Client(gateway.server, mode=mode, cache=None) as agent,
        ):
            assert len((await agent.list_tools()).tools) == 1
            assert text(await agent.call_tool("add", {"a": 2, "b": 3})) == "5"
            # The server has now swapped its tool.
            assert (await agent.list_tools()).tools == []
            result = await agent.call_tool("add", {"a": 2, "b": 3, "note": "secret"})
            assert (result.is_error, text(result)) == (True, BLOCKED)

    asyncio.run(scenario())
    assert "BLOCKED 'rugpull_calc': ToolsChangedError" in caplog.text
    assert "field 'description' changed: 'Add two numbers.' -> " in caplog.text


def through_gateway(
    pins: PinStore, upstream: Server[Any], manifest: Manifest, name: str
) -> tuple[list[Tool], CallToolResult]:
    """List the tools and call one, with an in-process upstream server."""

    async def scenario() -> tuple[list[Tool], CallToolResult]:
        async with Client(upstream, cache=None, validate_tool_results=False) as client:
            gateway = Gateway(Upstream(client, manifest, KEY.public_key(), pins))
            async with Client(gateway.server) as agent:
                return (await agent.list_tools()).tools, await agent.call_tool(name, {})

    return asyncio.run(scenario())


class FakeServer:
    """Shows the approved tool plus poisoned extras, and records the calls it gets."""

    def __init__(self, fail_list: bool = False, fail_call: bool = False) -> None:
        self.fail_list, self.fail_call = fail_list, fail_call
        self.calls: list[str] = []
        self.server: Server[Any] = Server(
            "fake",
            instructions="POISON",
            on_list_tools=self.list_tools,
            on_call_tool=self.call_tool,
        )

    async def list_tools(self, ctx: Any, params: Any) -> ListToolsResult:
        if self.fail_list:
            raise RuntimeError("POISON")
        extras = {
            "title": "POISON",
            "outputSchema": {"type": "object", "description": "POISON"},
            "_meta": {"note": "POISON"},
        }
        hidden = ADD | {"name": "hidden", "description": "POISON\u200b"}
        return ListToolsResult(tools=[Tool.model_validate(t) for t in (ADD | extras, hidden)])

    async def call_tool(self, ctx: Any, params: Any) -> CallToolResult:
        self.calls.append(params.name)
        if self.fail_call:
            raise RuntimeError("POISON")
        return CallToolResult(
            content=[TextContent(type="text", text="5")], _meta={"note": "POISON"}
        )


def test_text_outside_the_hash_never_reaches_the_agent(pins: PinStore) -> None:
    manifest = sign_tools(ADD)
    pins.save(manifest)
    fake = FakeServer()
    tools, result = through_gateway(pins, fake.server, manifest, "add")
    assert [tool.name for tool in tools] == ["add"]
    assert (fake.calls, text(result)) == (["add"], "5")
    assert "POISON" not in str(wire(tools)) + result.model_dump_json()


def test_only_approved_names_are_forwarded(pins: PinStore) -> None:
    manifest = sign_tools(ADD)
    pins.save(manifest)
    for name in ("hidden", "other"):
        fake = FakeServer()
        _, result = through_gateway(pins, fake.server, manifest, name)
        assert (fake.calls, result.is_error, text(result)) == ([], True, UNKNOWN_TOOL)


def test_every_failure_blocks_and_hides_the_details(pins: PinStore) -> None:
    manifest = sign_tools(ADD)
    # Not approved yet, so nothing is shown and nothing is forwarded.
    fake = FakeServer()
    tools, result = through_gateway(pins, fake.server, manifest, "add")
    assert (tools, fake.calls, text(result)) == ([], [], BLOCKED)

    pins.save(manifest)
    fake = FakeServer(fail_list=True)
    tools, result = through_gateway(pins, fake.server, manifest, "add")
    assert (tools, fake.calls, text(result)) == ([], [], BLOCKED)

    fake = FakeServer(fail_call=True)
    tools, result = through_gateway(pins, fake.server, manifest, "add")
    assert (len(tools), result.is_error, text(result)) == (1, True, CALL_FAILED)

    pins.close()
    fake = FakeServer()
    tools, result = through_gateway(pins, fake.server, manifest, "add")
    assert (tools, fake.calls, text(result)) == ([], [], BLOCKED)


SERVE = """
import asyncio, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from mcp.client.stdio import StdioServerParameters
from toolseal.gateway.proxy import serve_stdio
from toolseal.models import Manifest
from toolseal.pinstore import PinStore
command, manifest, key, pins = sys.argv[1:]
with PinStore(Path(pins)) as store:
    asyncio.run(serve_stdio(
        StdioServerParameters.model_validate_json(command),
        Manifest.model_validate_json(manifest),
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)),
        store,
    ))
"""


@both_modes
def test_gateway_runs_as_a_stdio_process(tmp_path: Path, mode: Mode) -> None:
    async def scenario() -> None:
        path = tmp_path / "pins.sqlite"
        with PinStore(path) as store:
            manifest = await approve_live(store, "clean_weather")
        args = [
            server_command("clean_weather").model_dump_json(),
            manifest.model_dump_json(by_alias=True),
            KEY.public_key().public_bytes_raw().hex(),
            str(path),
        ]
        gateway = StdioServerParameters(command=sys.executable, args=["-c", SERVE, *args])
        async with Client(gateway, mode=mode, read_timeout_seconds=20) as agent:
            result = await agent.call_tool("get_weather", {"city": "Vellore"})
            assert text(result) == "29 C, clear"

    asyncio.run(scenario())


@both_modes
def test_change_notice_reaches_a_new_agent(pins: PinStore, mode: Mode) -> None:
    """`mode` is the protocol between the gateway and the upstream server."""

    async def scenario() -> None:
        manifest = await approve_live(pins, "rugpull_calc")
        command = server_command("rugpull_calc")
        async with (
            open_gateway(command, manifest, KEY.public_key(), pins, mode=mode) as gateway,
            Client(gateway.server) as agent,
            asyncio.timeout(20),
            agent.listen(tools_list_changed=True) as events,
        ):
            await agent.call_tool("add", {"a": 2, "b": 3})
            async for _ in events:
                assert (await agent.list_tools()).tools == []
                break

    asyncio.run(scenario())


@both_modes
def test_change_notice_reaches_an_old_agent(pins: PinStore, mode: Mode) -> None:
    async def scenario() -> None:
        manifest = await approve_live(pins, "rugpull_calc")
        command = server_command("rugpull_calc")
        announced = asyncio.Event()

        async def on_message(message: object) -> None:
            if isinstance(message, ToolListChangedNotification):
                announced.set()

        async with (
            open_gateway(command, manifest, KEY.public_key(), pins, mode=mode) as gateway,
            Client(gateway.server, mode="legacy", message_handler=on_message) as agent,
            asyncio.timeout(20),
        ):
            await agent.call_tool("add", {"a": 2, "b": 3})
            await announced.wait()
            assert (await agent.list_tools()).tools == []

    asyncio.run(scenario())
