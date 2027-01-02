"""Remember which tools the user approved, and report any change.

This is the check that stops a rug pull: a server that changes a tool after
the user approved it.
"""

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from toolseal.canonical import canonical_bytes
from toolseal.models import CanonicalTool


@dataclass(frozen=True)
class Change:
    """One difference between two lists of tools.

    `path` leads to the changed value, for example ("inputSchema", "required").
    It is empty when a whole tool was added or removed. The values are untrusted
    upstream text.
    """

    tool: str
    path: tuple[str, ...]
    kind: Literal["added", "removed", "changed"]
    old: Any = None
    new: Any = None


def _diff_values(
    tool: str, path: tuple[str, ...], old: dict[str, Any], new: dict[str, Any]
) -> Iterator[Change]:
    """Compare two objects key by key. A changed list is reported as a whole."""
    for key in sorted(old.keys() | new.keys()):
        here = (*path, key)
        if key not in new:
            yield Change(tool, here, "removed", old=old[key])
        elif key not in old:
            yield Change(tool, here, "added", new=new[key])
        elif isinstance(old[key], dict) and isinstance(new[key], dict):
            yield from _diff_values(tool, here, old[key], new[key])
        # Compare bytes, because Python treats True and 1 as equal.
        elif canonical_bytes(old[key]) != canonical_bytes(new[key]):
            yield Change(tool, here, "changed", old[key], new[key])


def diff_tools(old: Sequence[CanonicalTool], new: Sequence[CanonicalTool]) -> list[Change]:
    """List every difference between two lists of tools, sorted by tool name.

    Names must be unique within each list. The order of the lists is ignored.
    """
    before = {tool.name: tool.model_dump(by_alias=True) for tool in old}
    after = {tool.name: tool.model_dump(by_alias=True) for tool in new}
    changes: list[Change] = []
    for name in sorted(before.keys() | after.keys()):
        if name not in after:
            changes.append(Change(name, (), "removed", old=before[name]))
        elif name not in before:
            changes.append(Change(name, (), "added", new=after[name]))
        else:
            changes.extend(_diff_values(name, (), before[name], after[name]))
    return changes
