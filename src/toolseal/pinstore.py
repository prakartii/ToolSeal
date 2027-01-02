"""Remember which tools the user approved, and report any change.

This is the check that stops a rug pull: a server that changes a tool after
the user approved it.
"""

import sqlite3
from collections.abc import Collection, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, Self

from cryptography.hazmat.primitives import constant_time

from toolseal.canonical import canonical_bytes
from toolseal.manifest import (
    canonical_manifest_bytes,
    canonical_tool_bytes,
    tool_leaf_hash,
    tools_root,
)
from toolseal.models import CanonicalTool, Manifest

_SCHEMA_VERSION = 1
_CREATE_TABLES = (
    """CREATE TABLE pins (
        server TEXT PRIMARY KEY,
        version INTEGER NOT NULL,
        merkle_root TEXT NOT NULL
    ) STRICT""",
    """CREATE TABLE pinned_tools (
        server TEXT NOT NULL REFERENCES pins (server),
        name TEXT NOT NULL,
        leaf_hash BLOB NOT NULL,
        canonical BLOB NOT NULL,
        PRIMARY KEY (server, name)
    ) STRICT""",
    f"PRAGMA user_version = {_SCHEMA_VERSION}",
)


class PinError(ValueError):
    """The pin store does not vouch for these tools. The caller must block."""


class PinStoreError(PinError):
    """The pin store cannot be read or written, or its content is damaged."""


class NotPinnedError(PinError):
    """The user has not approved this server, or not this version of it."""


class ToolsChangedError(PinError):
    """The tools differ from the approved ones. `changes` lists how."""

    def __init__(self, server: str, changes: "list[Change]") -> None:
        super().__init__(f"tools of {server!a} changed after approval")
        self.changes = changes


class RollbackError(PinError):
    """The version is older than the pinned one, or was reused for other tools."""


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


@dataclass(frozen=True)
class Pin:
    """What the user approved for one server. `tools` is sorted by name."""

    server: str
    version: int
    merkle_root: str
    tools: tuple[CanonicalTool, ...]


class PinStore:
    """Approved tools, kept in a SQLite file.

    The full canonical tools are stored next to their hashes, because a hash
    alone cannot show the user what changed.
    """

    def __init__(self, path: Path) -> None:
        """Open the store, and create it if the file does not exist."""
        try:
            self._db = sqlite3.connect(path, isolation_level=None)
        except sqlite3.Error as error:
            raise PinStoreError(f"cannot open the pin store: {error}") from error
        try:
            self._prepare()
        except PinStoreError:
            self.close()
            raise

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close the file."""
        self._db.close()

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        """Run a block as one write: all of it is saved, or none of it."""
        try:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        except sqlite3.Error as error:
            raise PinStoreError(f"cannot use the pin store: {error}") from error

    def _prepare(self) -> None:
        with self._transaction():
            found = self._db.execute("PRAGMA user_version").fetchone()[0]
            if found == 0:
                for statement in _CREATE_TABLES:
                    self._db.execute(statement)
            elif found != _SCHEMA_VERSION:
                raise PinStoreError(f"unknown pin store version {found}")

    def save(self, manifest: Manifest, allowed_hidden: Collection[str] = ()) -> None:
        """Pin the tools of a manifest that the user has just approved.

        Check the signature first with `verify_manifest`. Raises CanonicalError
        if the tools are not canonical or do not match `merkle_root`, and
        RollbackError if the version is not newer. Saving the same pin again is
        allowed and changes nothing.
        """
        canonical_manifest_bytes(manifest, allowed_hidden)
        server = manifest.server
        with self._transaction():
            # Read inside the transaction, so two approvals cannot overtake each other.
            _reject_rollback(self.get(server), manifest)
            self._db.execute("DELETE FROM pinned_tools WHERE server = ?", (server,))
            self._db.execute(
                "INSERT OR REPLACE INTO pins VALUES (?, ?, ?)",
                (server, manifest.version, manifest.merkle_root),
            )
            self._db.executemany(
                "INSERT INTO pinned_tools VALUES (?, ?, ?, ?)",
                [
                    (server, t.name, tool_leaf_hash(t), canonical_tool_bytes(t))
                    for t in manifest.tools
                ],
            )

    def get(self, server: str) -> Pin | None:
        """Return the pin of a server, or None if the user never approved it."""
        try:
            # One query, so another process cannot change the pin between two reads.
            rows = self._db.execute(
                """SELECT version, merkle_root, name, leaf_hash, canonical
                FROM pins LEFT JOIN pinned_tools USING (server)
                WHERE server = ?""",
                (server,),
            ).fetchall()
        except sqlite3.Error as error:
            raise PinStoreError(f"cannot read the pin store: {error}") from error
        if not rows:
            return None
        version, merkle_root = rows[0][:2]
        tools = [_load_tool(*row[2:]) for row in rows if row[2] is not None]
        tools.sort(key=lambda tool: tool.name)
        if not constant_time.bytes_eq(tools_root(tools).encode(), merkle_root.encode()):
            raise PinStoreError(f"pin of {server!a} is damaged")
        return Pin(server, version, merkle_root, tuple(tools))

    def check(self, server: str, version: int, tools: Sequence[CanonicalTool]) -> None:
        """Return if these are exactly the approved tools. Raise PinError if not.

        `version` is the version in the signed manifest. `tools` are the live
        tools, reduced with `reduce_tools`. Their order does not matter.
        """
        pin = self.get(server)
        if pin is None:
            raise NotPinnedError(f"{server!a} was never approved")
        if version < pin.version:
            raise RollbackError(f"version {version} is older than pinned {pin.version}")
        live = sorted(tools, key=lambda tool: tool.name)
        if not constant_time.bytes_eq(tools_root(live).encode(), pin.merkle_root.encode()):
            raise ToolsChangedError(server, diff_tools(pin.tools, live))
        if version > pin.version:
            raise NotPinnedError(f"version {version} is not approved, only {pin.version}")


def _reject_rollback(pin: Pin | None, manifest: Manifest) -> None:
    """Raise if this manifest must not replace the current pin."""
    if pin is None or manifest.version > pin.version:
        return
    if manifest.version < pin.version:
        raise RollbackError(f"version {manifest.version} is older than pinned {pin.version}")
    if manifest.merkle_root != pin.merkle_root:
        raise RollbackError(f"version {pin.version} is already pinned with other tools")


def _load_tool(name: str, leaf: bytes, canonical: bytes) -> CanonicalTool:
    """Rebuild a stored tool, and check that it still matches its stored hash."""
    try:
        tool = CanonicalTool.model_validate_json(canonical)
        intact = tool.name == name and constant_time.bytes_eq(tool_leaf_hash(tool), leaf)
    except ValueError as error:
        raise PinStoreError(f"pinned tool {name!a} is damaged") from error
    if not intact:
        raise PinStoreError(f"pinned tool {name!a} is damaged")
    return tool
