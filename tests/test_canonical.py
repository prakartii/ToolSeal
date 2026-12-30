"""Tests for canonical.py. JCS vectors are copied from RFC 8785."""

import json
import struct
import sys
import unicodedata
from typing import Any

import pytest

from toolseal.canonical import (
    MAX_DEPTH,
    CanonicalError,
    canonical_bytes,
    canonicalize_schema,
    find_hidden,
    normalize_prose,
    require_normalized,
)

# RFC 8785 Appendix B: IEEE 754 bits and expected text.
NUMBER_VECTORS = [
    ("0000000000000000", "0"),
    ("8000000000000000", "0"),
    ("0000000000000001", "5e-324"),
    ("8000000000000001", "-5e-324"),
    ("7fefffffffffffff", "1.7976931348623157e+308"),
    ("ffefffffffffffff", "-1.7976931348623157e+308"),
    ("4340000000000000", "9007199254740992"),
    ("c340000000000000", "-9007199254740992"),
    ("4430000000000000", "295147905179352830000"),
    ("44b52d02c7e14af5", "9.999999999999997e+22"),
    ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"),
    ("444b1ae4d6e2ef4e", "999999999999999700000"),
    ("444b1ae4d6e2ef4f", "999999999999999900000"),
    ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
    ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"),
    ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"),
    ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"),
    ("becbf647612f3696", "-0.0000033333333333333333"),
    ("43143ff3c1cb0959", "1424953923781206.2"),
]


@pytest.mark.parametrize(("bits", "expected"), NUMBER_VECTORS)
def test_rfc8785_numbers(bits: str, expected: str) -> None:
    number = struct.unpack(">d", bytes.fromhex(bits))[0]
    assert canonical_bytes(number) == expected.encode()


def test_rfc8785_object() -> None:
    """RFC 8785 section 3.2.2 input and section 3.2.3 output."""
    source = r"""{
      "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
      "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
      "literals": [null, true, false]
    }"""
    expected = (
        '{"literals":[null,true,false],"numbers":[333333333.3333333,'
        '1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
    )
    assert canonical_bytes(json.loads(source)) == expected.encode()


def test_rfc8785_key_order() -> None:
    """RFC 8785 section 3.2.3: keys sort by UTF-16 code units."""
    source = {
        "\u20ac": "Euro Sign",
        "\r": "Carriage Return",
        "\ufb33": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\U0001f600": "Emoji: Grinning Face",
        "\u0080": "Control",
        "\u00f6": "Latin Small Letter O With Diaeresis",
    }
    assert list(json.loads(canonical_bytes(source)).values()) == [
        "Carriage Return",
        "One",
        "Control",
        "Latin Small Letter O With Diaeresis",
        "Euro Sign",
        "Emoji: Grinning Face",
        "Hebrew Letter Dalet With Dagesh",
    ]


@pytest.mark.parametrize(
    "value", [float("nan"), float("inf"), 2**53, "\ud800", {"\ud800": 1}, {1: 2}, b"x"]
)
def test_unserializable_values_raise(value: object) -> None:
    with pytest.raises(CanonicalError):
        canonical_bytes(value)


HIDDEN = [
    "\u200b",  # zero width space
    "\u200d",  # zero width joiner
    "\u202e",  # right-to-left override
    "\u2066",  # left-to-right isolate
    "\ufeff",  # byte order mark
    "\u00ad",  # soft hyphen
    "\U000e0041",  # tag letter A
    "\ufe0f",  # variation selector 16
    "\U000e0100",  # variation selector 17
    "\u3164",  # Hangul filler
    "\u2028",  # line separator
    "\x1b",  # escape
    "\ue000",  # private use
    "\u0378",  # unassigned
]


@pytest.mark.parametrize("char", HIDDEN)
def test_hidden_characters_are_rejected(char: str) -> None:
    text = f"get{char}weather"
    assert [(h.index, h.codepoint) for h in find_hidden(text)] == [(3, f"U+{ord(char):04X}")]
    for check in (normalize_prose, require_normalized):
        with pytest.raises(CanonicalError) as caught:
            check(text, "description")
        assert caught.value.field == "description"
        assert f"U+{ord(char):04X}" in caught.value.reason


def test_visible_text_and_line_breaks_pass() -> None:
    text = "Get the weather.\n\tमौसम बताओ 😀\r\n"
    assert find_hidden(text) == []
    assert normalize_prose(text, "description") == text


def test_allow_list_covers_only_listed_characters() -> None:
    assert normalize_prose("⚠\ufe0f", "d", {"\ufe0f"}) == "⚠\ufe0f"
    with pytest.raises(CanonicalError):
        normalize_prose("⚠\ufe0f\u200b", "d", {"\ufe0f"})


def test_nfkc_never_produces_a_hidden_character() -> None:
    """The hidden check runs before NFKC, so NFKC must not create new ones."""
    for codepoint in range(sys.maxunicode + 1):
        char = chr(codepoint)
        if not find_hidden(char):
            assert not find_hidden(unicodedata.normalize("NFKC", char)), hex(codepoint)


def test_prose_is_normalized_but_names_are_rejected() -> None:
    assert normalize_prose("ｒｅａｄ ﬁle", "description") == "read file"
    assert require_normalized("read_file", "name") == "read_file"
    for text in ("ｒｅａｄ", "ﬁle", "\u0958"):
        with pytest.raises(CanonicalError, match="NFKC"):
            require_normalized(text, "name")


def test_schema_prose_keywords_are_normalized_at_every_level() -> None:
    schema = {
        "type": "object",
        "description": "ﬁ",
        "properties": {
            "description": {"type": "string", "title": "ﬁ"},
            "list": {"type": "array", "items": {"anyOf": [{"description": "ﬁ"}, True]}},
        },
        "$defs": {"x": {"not": {"title": "ﬁ"}}},
    }
    assert canonicalize_schema(schema, "inputSchema") == json.loads(
        json.dumps(schema, ensure_ascii=False).replace("ﬁ", "fi")
    )


@pytest.mark.parametrize(
    ("prop", "field"),
    [
        ({"enum": ["ok", "ﬁ"]}, "inputSchema.properties.a.enum[1]"),
        ({"const": "\u0958"}, "inputSchema.properties.a.const"),
        ({"pattern": "ﬁ"}, "inputSchema.properties.a.pattern"),
        ({"default": {"description": "ﬁ"}}, "inputSchema.properties.a.default.description"),
        ({"x-unknown": {"title": "ﬁ"}}, "inputSchema.properties.a.x-unknown.title"),
        ({"maximum": 2**53}, "inputSchema.properties.a.maximum"),
        ({"maximum": 1e30}, "inputSchema.properties.a.maximum"),
        ({"default": float("nan")}, "inputSchema.properties.a.default"),
    ],
)
def test_schema_data_is_rejected_not_rewritten(prop: dict[str, Any], field: str) -> None:
    with pytest.raises(CanonicalError) as caught:
        canonicalize_schema({"properties": {"a": prop}}, "inputSchema")
    assert caught.value.field == field


@pytest.mark.parametrize("key", ["ﬁ", "a\u200b", 1])
def test_bad_property_names_are_rejected(key: object) -> None:
    with pytest.raises(CanonicalError):
        canonicalize_schema({"properties": {key: {}}}, "inputSchema")


@pytest.mark.parametrize("keyword", ["not", "default", "x-unknown"])
def test_depth_limit(keyword: str) -> None:
    def nest(levels: int) -> dict[str, Any]:
        schema: dict[str, Any] = {}
        for _ in range(levels):
            schema = {keyword: schema}
        return schema

    assert canonicalize_schema(nest(MAX_DEPTH), "s") == nest(MAX_DEPTH)
    for levels in (MAX_DEPTH + 1, 50_000):
        with pytest.raises(CanonicalError, match="nested"):
            canonicalize_schema(nest(levels), "s")
