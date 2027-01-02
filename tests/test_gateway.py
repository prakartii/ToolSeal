"""Tests for the gateway. Upstreams are the demo servers, or small in-process servers."""

import asyncio
import logging
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import Client
from mcp.server.lowlevel import Server
from mcp.types import ListToolsResult, Tool

from support import connect
from toolseal.crypto import SignatureError, sign_manifest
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
            manifest = sign_tools(*[t.model_dump(by_alias=True, mode="json") for t in page.tools])
            pins.save(manifest)
            upstream = Upstream(client, manifest, KEY.public_key(), pins)
            assert [t.name for t in await upstream.approved_tools()] == ["get_weather"]

    asyncio.run(scenario())
