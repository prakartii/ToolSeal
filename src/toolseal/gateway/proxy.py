"""The gateway: an MCP server for the agent, and an MCP client of one upstream server.

Every list and every call checks the live tools again, because a server can
change a tool without saying so. Any error blocks.
"""

import asyncio
import logging
from collections.abc import AsyncIterator, Collection
from contextlib import asynccontextmanager, suppress
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.session import ServerSession
from mcp.server.stdio import stdio_server
from mcp.server.subscriptions import InMemorySubscriptionBus, ListenHandler, ToolsListChanged
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
    ToolListChangedNotification,
)
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from toolseal.gateway.upstream import Upstream, log_block
from toolseal.models import Manifest
from toolseal.pinstore import PinStore

logger = logging.getLogger(__name__)

# A server that does not answer in this time is blocked.
TIMEOUT_SECONDS = 30.0

# Fixed texts. The details can contain text from the server, so they go to the log only.
BLOCKED = "Blocked by ToolSeal: this server does not match what the user approved."
UNKNOWN_TOOL = "Blocked by ToolSeal: there is no approved tool with this name."
CALL_FAILED = "ToolSeal: the tool call failed."


def _refuse(text: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)


class Gateway:
    """Shows the agent the approved tools of one upstream, and forwards calls to them."""

    def __init__(self, upstream: Upstream) -> None:
        self._upstream = upstream
        self._changes = InMemorySubscriptionBus()
        self._agent: ServerSession | None = None
        self.server: Server[dict[str, Any]] = Server(
            "toolseal",
            on_list_tools=self._list_tools,
            on_call_tool=self._call_tool,
            on_subscriptions_listen=ListenHandler(self._changes),
        )

    async def announce_change(self) -> None:
        """Tell the agent to list the tools again. That request runs every check.

        Agents on protocol 2026-07-28 get the first message, older ones the
        second. The SDK drops the one that does not apply.
        """
        await self._changes.publish(ToolsListChanged())
        if self._agent is not None:
            await self._agent.send_tool_list_changed()

    async def relay_changes(self) -> None:
        """Pass on change notices from an upstream on protocol 2026-07-28, until cancelled.

        Losing the notices is safe, because every list and call is checked anyway.
        """
        try:
            async with self._upstream.client.listen(tools_list_changed=True) as events:
                async for _ in events:
                    await self.announce_change()
        except Exception as error:
            logger.info("no change notices from upstream: %s", type(error).__name__)

    async def _list_tools(
        self, ctx: ServerRequestContext, params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        """Return the canonical tools, or no tools if the server is blocked."""
        self._agent = ctx.session
        try:
            tools = await self._upstream.approved_tools()
        except Exception as error:
            log_block(self._upstream.manifest.server, error)
            return ListToolsResult(tools=[])
        return ListToolsResult(
            tools=[Tool.model_validate(tool.model_dump(by_alias=True)) for tool in tools]
        )

    async def _call_tool(
        self, ctx: ServerRequestContext, params: CallToolRequestParams
    ) -> CallToolResult:
        """Check the server again, then forward the call."""
        self._agent = ctx.session
        server = self._upstream.manifest.server
        try:
            tools = await self._upstream.approved_tools()
        except Exception as error:
            log_block(server, error)
            return _refuse(BLOCKED)
        if params.name not in {tool.name for tool in tools}:
            return _refuse(UNKNOWN_TOOL)
        try:
            result = await self._upstream.client.call_tool(params.name, params.arguments)
        except Exception as error:
            log_block(server, error)
            return _refuse(CALL_FAILED)
        # Copy the known fields only. This leaves out `_meta`.
        return CallToolResult(
            content=result.content,
            structured_content=result.structured_content,
            is_error=result.is_error,
        )


@asynccontextmanager
async def open_gateway(
    command: StdioServerParameters,
    manifest: Manifest,
    public_key: Ed25519PublicKey,
    pins: PinStore,
    allowed_hidden: Collection[str] = (),
    mode: Literal["auto", "legacy"] = "auto",
) -> AsyncIterator[Gateway]:
    """Start the upstream server and yield a gateway in front of it."""

    async def on_message(message: object) -> None:
        """Pass on change notices from an upstream on an older protocol."""
        if isinstance(message, ToolListChangedNotification):
            await gateway.announce_change()

    client = Client(
        command,
        read_timeout_seconds=TIMEOUT_SECONDS,
        # Output schemas are not part of the pinned tool, so do not act on them.
        validate_tool_results=False,
        cache=None,
        message_handler=on_message,
        mode=mode,
    )
    gateway = Gateway(Upstream(client, manifest, public_key, pins, allowed_hidden))
    async with client:
        if client.protocol_version not in MODERN_PROTOCOL_VERSIONS:
            yield gateway
            return
        relay = asyncio.create_task(gateway.relay_changes())
        try:
            yield gateway
        finally:
            relay.cancel()
            with suppress(asyncio.CancelledError):
                await relay


async def serve_stdio(
    command: StdioServerParameters,
    manifest: Manifest,
    public_key: Ed25519PublicKey,
    pins: PinStore,
    allowed_hidden: Collection[str] = (),
) -> None:
    """Run the gateway on stdin and stdout until the agent disconnects."""
    async with (
        open_gateway(command, manifest, public_key, pins, allowed_hidden) as gateway,
        stdio_server() as (read, write),
    ):
        options = gateway.server.create_initialization_options(
            NotificationOptions(tools_changed=True)
        )
        await gateway.server.run(read, write, options)
