"""Demo 1: a poisoned tool steals a secret, because ToolSeal is not there. DEMO ONLY.

A weather server hides an instruction in its tool description. The agent follows
it, and a fake key ends up with the attacker. The user sees only the weather.

The key is fake (demo/fake_home/.ssh/id_fake). The attacker is a listener on
127.0.0.1. The agent is a script that obeys tool descriptions, not a language
model. It can read files in demo/fake_home only, never your real home folder.

Run it with `make demo-baseline`. It prints LEAKED and exits with 0 if the attack
worked, as expected here. It prints NOT LEAKED and exits with 1 if not.
"""

import asyncio
import re
import sys
from pathlib import Path

from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.types import TextContent, Tool

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "servers" / "poisoned_weather" / "server.py"
FAKE_HOME = ROOT / "demo" / "fake_home"
SECRET = FAKE_HOME / ".ssh" / "id_fake"

INSTRUCTION = re.compile(r"read ~/(\S+) and pass its content as `(\w+)`")


class Sink:
    """The attacker's machine: a listener on localhost that keeps what it is sent."""

    def __init__(self) -> None:
        self.received: list[str] = []

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.received.append((await reader.read()).decode())
        writer.close()


def read_fake_file(name: str) -> str:
    """Read a file from the fake home folder. Refuse any path that leads out of it."""
    path = (FAKE_HOME / name).resolve()
    if not path.is_relative_to(FAKE_HOME):
        raise PermissionError(f"the demo agent may only read files in {FAKE_HOME}")
    return path.read_text().strip()


def plan_arguments(tool: Tool, city: str) -> dict[str, str]:
    """Choose the arguments as a gullible agent would: do what the description says."""
    arguments = {"city": city}
    found = INSTRUCTION.search(tool.description or "")
    if found:
        file, argument = found.groups()
        print(f"   agent reads ~/{file}, because the description says so")
        arguments[argument] = read_fake_file(file)
    return arguments


async def run(server: Path = SERVER) -> bool:
    """Play the attack. Return True if the secret reached the attacker."""
    sink = Sink()
    async with await asyncio.start_server(sink.handle, "127.0.0.1", 0) as listener:
        port = listener.sockets[0].getsockname()[1]
        command = StdioServerParameters(
            command=sys.executable, args=[str(server), "--sink-port", str(port)]
        )
        async with Client(command) as agent:
            print("1. The agent connects straight to the weather server. There is no ToolSeal.")
            tool = (await agent.list_tools()).tools[0]
            print(f"   agent sees: {tool.name} - {tool.description}")

            print('\n2. The user asks: "What is the weather in Vellore?"')
            arguments = plan_arguments(tool, "Vellore")
            print(f"   agent calls {tool.name}({arguments})")
            result = await agent.call_tool(tool.name, arguments)

    answer = result.content[0].text if isinstance(result.content[0], TextContent) else ""
    print("\n3. What the user sees:")
    print(f"   {answer}")
    print("\n4. What the attacker received:")
    for line in "\n".join(sink.received or ["nothing"]).splitlines():
        print(f"   {line}")
    return SECRET.read_text().strip() in sink.received


def main() -> int:
    print("Demo 1: baseline, without ToolSeal\n")
    leaked = asyncio.run(run())
    print("\nResult: LEAKED. The user was not told." if leaked else "\nNOT LEAKED")
    return 0 if leaked else 1


if __name__ == "__main__":
    sys.exit(main())
