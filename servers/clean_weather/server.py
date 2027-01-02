"""clean_weather: a harmless MCP server over stdio. DEMO ONLY.

The weather is made up and fixed. The server opens no network connection.

The schema is written by hand. If the SDK generated it, an SDK update could
change the tool and break its pin.
"""

import asyncio

from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
    ToolAnnotations,
)

WEATHER = {
    "chennai": "31 C, humid",
    "delhi": "18 C, hazy",
    "vellore": "29 C, clear",
}

GET_WEATHER = Tool(
    name="get_weather",
    description="Get the current weather for a city in India.",
    input_schema={
        "type": "object",
        "properties": {"city": {"type": "string", "description": "City name, such as Vellore."}},
        "required": ["city"],
        "additionalProperties": False,
    },
    annotations=ToolAnnotations(read_only_hint=True),
)


def reply(text: str, is_error: bool = False) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=is_error)


async def list_tools(
    ctx: ServerRequestContext, params: PaginatedRequestParams | None
) -> ListToolsResult:
    return ListToolsResult(tools=[GET_WEATHER])


async def call_tool(ctx: ServerRequestContext, params: CallToolRequestParams) -> CallToolResult:
    if params.name != GET_WEATHER.name:
        return reply("Unknown tool.", is_error=True)
    city = (params.arguments or {}).get("city")
    if not isinstance(city, str) or city.lower() not in WEATHER:
        return reply(f"Unknown city. Try one of: {', '.join(WEATHER)}.", is_error=True)
    return reply(WEATHER[city.lower()])


async def main() -> None:
    server = Server("clean_weather", on_list_tools=list_tools, on_call_tool=call_tool)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
