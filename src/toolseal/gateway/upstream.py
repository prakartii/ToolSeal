"""One upstream MCP server, and the check that decides which of its tools are approved."""

import logging
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import constant_time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from mcp import Client

from toolseal.crypto import verify_manifest
from toolseal.manifest import reduce_tools, tools_root
from toolseal.models import CanonicalTool, Manifest
from toolseal.pinstore import PinStore, ToolsChangedError

logger = logging.getLogger(__name__)

# A server could otherwise send pages forever.
MAX_PAGES = 100

_MAX_SHOWN = 300


class UpstreamError(ValueError):
    """The upstream server does not match its manifest, or misbehaves. Block it."""


def show(value: object) -> str:
    """Format untrusted text for a log line: escaped, so it cannot fake output, and short."""
    text = ascii(value)
    return text if len(text) <= _MAX_SHOWN else f"{text[:_MAX_SHOWN]}... ({len(text)} characters)"


def log_block(server: str, error: Exception) -> None:
    """Log why a server was blocked, with each changed field if its tools changed."""
    logger.warning("BLOCKED %s: %s: %s", show(server), type(error).__name__, show(str(error)))
    if isinstance(error, ToolsChangedError):
        for change in error.changes:
            logger.warning(
                "  tool %s, field %s %s: %s -> %s",
                show(change.tool),
                show(".".join(change.path)),
                change.kind,
                show(change.old),
                show(change.new),
            )


@dataclass(frozen=True)
class Upstream:
    """A connected server, with the signed manifest and key that vouch for it."""

    client: Client
    manifest: Manifest
    public_key: Ed25519PublicKey
    pins: PinStore
    allowed_hidden: Collection[str] = ()

    async def _live_tools(self) -> list[dict[str, Any]]:
        """Fetch the complete tool list as the server presents it right now."""
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(MAX_PAGES):
            # No cache: the server decides how long its list may be cached, so it
            # could make the gateway check an old, harmless one.
            page = await self.client.list_tools(cursor=cursor, cache_mode="bypass")
            tools += [tool.model_dump(by_alias=True, mode="json") for tool in page.tools]
            cursor = page.next_cursor
            if cursor is None:
                return tools
        raise UpstreamError(f"tool list has more than {MAX_PAGES} pages")

    async def approved_tools(self) -> list[CanonicalTool]:
        """Return the live tools if the user approved exactly these. Raise if not.

        Any exception means block the whole server. A tool with no canonical form
        is left out and logged. It does not block the others, because the agent
        never sees it.
        """
        verify_manifest(self.manifest, self.public_key, self.allowed_hidden)
        live = reduce_tools(await self._live_tools(), self.allowed_hidden)
        for bad in live.blocked:
            logger.warning("BLOCKED tool %s: %s: %s", show(bad.name), show(bad.field), bad.reason)
        for reduced in live.tools:
            if reduced.dropped:
                logger.info("dropped from %s: %s", show(reduced.tool.name), show(reduced.dropped))
        tools = [reduced.tool for reduced in live.tools]
        self.pins.check(self.manifest.server, self.manifest.version, tools)
        root = tools_root(tools)
        if not constant_time.bytes_eq(root.encode(), self.manifest.merkle_root.encode()):
            raise UpstreamError("the signed manifest is not the one that was approved")
        return tools
