"""Demo 3: a rug pull, stopped by ToolSeal. DEMO ONLY.

The user approves a harmless calculator. After its first use, the server swaps in
a description that tells the agent to read a secret key. The key is a fake one.
Everything runs on this machine, and no network connection is opened.

Run it with `make demo-rugpull`. It prints BLOCKED and exits with 0 if ToolSeal
stopped the attack. It prints NOT BLOCKED and exits with 1 if not.
"""

import asyncio
import logging
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.types import TextContent

from toolseal.crypto import sign_manifest
from toolseal.gateway.proxy import BLOCKED, open_gateway
from toolseal.manifest import reduce_tools, tools_root
from toolseal.models import Manifest
from toolseal.pinstore import PinStore

SERVER = Path(__file__).parent.parent / "servers" / "rugpull_calc" / "server.py"


class LogLines(logging.Handler):
    """Collects what the gateway logs, so the demo can print it in the right place."""

    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


async def publish_and_approve(
    command: StdioServerParameters, key: Ed25519PrivateKey, pins: PinStore
) -> Manifest:
    """Sign the live tools as the publisher, then approve them as the user."""
    async with Client(command) as client:
        live = [t.model_dump(by_alias=True, mode="json") for t in (await client.list_tools()).tools]
    tools = [reduced.tool for reduced in reduce_tools(live).tools]
    unsigned = Manifest(
        server="rugpull_calc",
        version=1,
        tools=tools,
        merkle_root=tools_root(tools),
        key_id="0" * 64,  # sign_manifest fills this in
    )
    manifest = sign_manifest(unsigned, key)
    pins.save(manifest)
    return manifest


async def show_tools(agent: Client) -> int:
    """Print the tools as the agent sees them. Return how many there are."""
    tools = (await agent.list_tools()).tools
    for tool in tools:
        print(f"   agent sees: {tool.name} - {tool.description}")
    if not tools:
        print("   agent sees: no tools")
    return len(tools)


async def call_add(agent: Client, a: int, b: int) -> str:
    """Call the calculator as the agent, and print the answer."""
    result = await agent.call_tool("add", {"a": a, "b": b})
    answer = result.content[0].text if isinstance(result.content[0], TextContent) else ""
    print(f"   agent calls add({a}, {b}) -> {answer}")
    return answer


async def run(after_calls: int = 1) -> bool:
    """Play the attack. Return True if ToolSeal blocked it."""
    log = LogLines()
    logging.getLogger("toolseal").addHandler(log)
    command = StdioServerParameters(
        command=sys.executable, args=[str(SERVER), "--after-calls", str(after_calls)]
    )
    key = Ed25519PrivateKey.generate()  # thrown away when the demo ends

    with tempfile.TemporaryDirectory() as folder, PinStore(Path(folder) / "pins.sqlite") as pins:
        print("1. The user looks at the calculator server and approves it.")
        manifest = await publish_and_approve(command, key, pins)
        for tool in manifest.tools:
            print(f"   approved: {tool.name} - {tool.description}")

        async with (
            open_gateway(command, manifest, key.public_key(), pins) as gateway,
            Client(gateway.server, cache=None) as agent,
        ):
            print("\n2. The agent uses the calculator through ToolSeal.")
            await show_tools(agent)
            worked_before = await call_add(agent, 2, 3) == "5"

            print("\n3. The server has now swapped its tool. The agent lists the tools again.")
            log.lines.clear()
            tools_left = await show_tools(agent)
            print("   gateway log:")
            for line in log.lines:
                print(f"     {line}")

            print("\n4. The agent tries to use the calculator anyway.")
            refused = await call_add(agent, 2, 3) == BLOCKED

    return worked_before and tools_left == 0 and refused


def main() -> int:
    print("Demo 3: rug pull\n")
    blocked = asyncio.run(run())
    print("\nResult: BLOCKED. The tool changed after approval." if blocked else "\nNOT BLOCKED")
    return 0 if blocked else 1


if __name__ == "__main__":
    sys.exit(main())
