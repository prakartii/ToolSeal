"""The toolseal command line (workstream C). Commands are added as modules land."""

import typer

app = typer.Typer(help="ToolSeal: a security gateway for MCP tools.", no_args_is_help=True)


@app.callback()
def main() -> None:
    """ToolSeal command line."""
