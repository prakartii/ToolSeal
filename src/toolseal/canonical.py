"""Canonical form of tool text and JSON.

Two parties can only compare hashes if they serialize a tool to the same bytes.
This module normalizes prose with NFKC, rejects text that must not be rewritten,
rejects hidden characters, and serializes with RFC 8785 (JCS).

Every problem raises CanonicalError. Callers block the tool.
"""

import unicodedata
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any

import rfc8785

# Largest integer that a JSON number (IEEE 754 double) holds exactly.
MAX_SAFE_INTEGER = 2**53 - 1

# Deeper schemas are blocked, so a hostile server cannot exhaust the stack.
MAX_DEPTH = 64

# Format (bidi, zero width, tags), control, private use, surrogate, unassigned,
# line separator, paragraph separator. Unassigned code points are included because
# their normalization can differ between Python versions.
_HIDDEN_CATEGORIES = frozenset({"Cf", "Cc", "Co", "Cs", "Cn", "Zl", "Zp"})
_ALLOWED_CONTROLS = frozenset("\t\n\r")

# Characters that render as nothing but are in other categories.
_HIDDEN_RANGES = (
    (0x034F, 0x034F),  # combining grapheme joiner
    (0x115F, 0x1160),  # Hangul fillers
    (0x17B4, 0x17B5),  # Khmer inherent vowels
    (0x180B, 0x180F),  # Mongolian variation selectors
    (0x2800, 0x2800),  # Braille blank
    (0x3164, 0x3164),  # Hangul filler
    (0xFE00, 0xFE0F),  # variation selectors
    (0xFFA0, 0xFFA0),  # halfwidth Hangul filler
    (0xE0100, 0xE01EF),  # variation selectors supplement
)

# JSON Schema keywords that hold other schemas. Keywords not listed here hold data.
_SCHEMA_KEYWORDS = frozenset(
    {
        "additionalItems",
        "additionalProperties",
        "contains",
        "contentSchema",
        "else",
        "if",
        "items",
        "not",
        "propertyNames",
        "then",
        "unevaluatedItems",
        "unevaluatedProperties",
    }
)
_SCHEMA_LIST_KEYWORDS = frozenset({"allOf", "anyOf", "items", "oneOf", "prefixItems"})
_SCHEMA_MAP_KEYWORDS = frozenset(
    {"$defs", "definitions", "dependentSchemas", "patternProperties", "properties"}
)
_PROSE_KEYWORDS = frozenset({"description", "title"})


class CanonicalError(ValueError):
    """The input has no safe canonical form. The tool must be blocked."""

    def __init__(self, field: str, reason: str) -> None:
        super().__init__(f"{field}: {reason}")
        self.field = field
        self.reason = reason


@dataclass(frozen=True)
class HiddenChar:
    """One invisible, bidi or otherwise hidden character found in a string."""

    index: int
    codepoint: str
    name: str


def _is_hidden(char: str) -> bool:
    if char in _ALLOWED_CONTROLS:
        return False
    if unicodedata.category(char) in _HIDDEN_CATEGORIES:
        return True
    return any(low <= ord(char) <= high for low, high in _HIDDEN_RANGES)


def find_hidden(text: str) -> list[HiddenChar]:
    """List every hidden character in text, in order."""
    return [
        HiddenChar(i, f"U+{ord(c):04X}", unicodedata.name(c, "unnamed"))
        for i, c in enumerate(text)
        if _is_hidden(c)
    ]


def _reject_hidden(text: str, field: str, allowed: Collection[str]) -> None:
    for hit in find_hidden(text):
        if text[hit.index] not in allowed:
            raise CanonicalError(field, f"hidden character {hit.codepoint} ({hit.name})")


def normalize_prose(text: str, field: str, allowed_hidden: Collection[str] = ()) -> str:
    """NFKC normalize text that is only read, such as a description."""
    _reject_hidden(text, field, allowed_hidden)
    return unicodedata.normalize("NFKC", text)


def require_normalized(text: str, field: str, allowed_hidden: Collection[str] = ()) -> str:
    """Return text unchanged, or raise if NFKC would change it.

    Used for names and schema values. Rewriting them could make the agent send
    something that the upstream server does not accept.
    """
    _reject_hidden(text, field, allowed_hidden)
    if not unicodedata.is_normalized("NFKC", text):
        raise CanonicalError(field, "not in NFKC form")
    return text


def _check_depth(field: str, depth: int) -> None:
    if depth > MAX_DEPTH:
        # The path is as deep as the input, so keep only its start.
        raise CanonicalError(field[:80], f"nested deeper than {MAX_DEPTH} levels")


def _check_key(key: object, field: str, allowed: Collection[str]) -> str:
    if not isinstance(key, str):
        raise CanonicalError(field, "object key is not a string")
    return require_normalized(key, f"{field} key {key!a}", allowed)


def _check_data(value: Any, field: str, allowed: Collection[str], depth: int) -> Any:
    """Check a value that must not be rewritten, and return it."""
    _check_depth(field, depth)
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return require_normalized(value, field, allowed)
    if isinstance(value, int | float):
        # Written this way round so that NaN is rejected too.
        if not abs(value) <= MAX_SAFE_INTEGER:
            raise CanonicalError(field, "number is outside the safe JSON range")
        return value
    if isinstance(value, list):
        return [_check_data(v, f"{field}[{i}]", allowed, depth + 1) for i, v in enumerate(value)]
    if isinstance(value, dict):
        return {
            _check_key(k, field, allowed): _check_data(v, f"{field}.{k}", allowed, depth + 1)
            for k, v in value.items()
        }
    raise CanonicalError(field, f"{type(value).__name__} is not a JSON type")


def _keyword_value(key: str, value: Any, field: str, allowed: Collection[str], depth: int) -> Any:
    """Canonicalize the value of one JSON Schema keyword."""
    if key in _PROSE_KEYWORDS and isinstance(value, str):
        return normalize_prose(value, field, allowed)
    if key in _SCHEMA_KEYWORDS and isinstance(value, dict):
        return canonicalize_schema(value, field, allowed, depth)
    if key in _SCHEMA_LIST_KEYWORDS and isinstance(value, list):
        _check_depth(field, depth)
        return [
            canonicalize_schema(v, f"{field}[{i}]", allowed, depth + 1) for i, v in enumerate(value)
        ]
    if key in _SCHEMA_MAP_KEYWORDS and isinstance(value, dict):
        _check_depth(field, depth)
        return {
            _check_key(k, field, allowed): canonicalize_schema(
                v, f"{field}.{k}", allowed, depth + 1
            )
            for k, v in value.items()
        }
    return _check_data(value, field, allowed, depth)


def canonicalize_schema(
    schema: Any, field: str, allowed_hidden: Collection[str] = (), depth: int = 0
) -> Any:
    """Canonicalize a JSON Schema.

    The `title` and `description` keywords are normalized. Everything else is
    checked and kept as it is. A property that is named "description", or a
    "description" key inside a `default` value, is data and is not rewritten.
    """
    if not isinstance(schema, dict):
        return _check_data(schema, field, allowed_hidden, depth)
    _check_depth(field, depth)
    return {
        _check_key(k, field, allowed_hidden): _keyword_value(
            k, v, f"{field}.{k}", allowed_hidden, depth + 1
        )
        for k, v in schema.items()
    }


def canonical_bytes(value: Any) -> bytes:
    """Serialize a JSON value with RFC 8785. The result is what gets hashed and signed."""
    try:
        return rfc8785.dumps(value)
    except (ValueError, RecursionError) as error:
        raise CanonicalError("json", f"cannot serialize: {error}") from error
