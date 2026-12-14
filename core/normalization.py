"""Canonical identifiers shared by policy, capability and behavior checks."""

from __future__ import annotations

import unicodedata
import re
from collections.abc import Iterator
from typing import Any


PATH_LIKE_KEYS = frozenset(
    {
        "path",
        "paths",
        "file",
        "filepath",
        "filename",
        "file_path",
        "file_name",
        "target_path",
        "target_file",
        "source_file",
        "source_path",
        "directory",
        "dir",
        "destination",
        "dest",
        "dst",
        "source",
        "src",
        "target",
        "location",
        "from",
        "to",
        "uri",
        "url",
        "base_dir",
        "root",
        "cwd",
        "input",
        "output",
    }
)


def normalize_field_key(value: str) -> str:
    """Apply compatibility normalization and remove invisible format chars."""
    normalized = unicodedata.normalize("NFKC", value)
    return "".join(char for char in normalized if unicodedata.category(char) != "Cf").strip()


def normalize_identifier(value: Any) -> str:
    """Canonical form used only when matching security-relevant identifiers."""
    if not isinstance(value, str):
        return ""
    return normalize_field_key(value).casefold()


_TOOL_VERSION_SUFFIX = re.compile(r"_v[0-9]+(?:_[0-9]+)*$")


def normalize_tool_name(value: Any) -> str:
    """Normalize common versioned tool aliases to their policy identity."""
    normalized = normalize_identifier(value)
    return _TOOL_VERSION_SUFFIX.sub("", normalized)


def _string_values(value: Any, depth: int) -> Iterator[str]:
    if depth > 50:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for nested in value.values():
            yield from _string_values(nested, depth + 1)
    elif isinstance(value, list):
        for nested in value:
            yield from _string_values(nested, depth + 1)


def iter_pathlike_values(value: Any, depth: int = 0) -> Iterator[str]:
    """Yield string values below any recognized path-bearing key."""
    if depth > 50:
        return
    if isinstance(value, dict):
        for key, nested in value.items():
            if isinstance(key, str) and normalize_identifier(key) in PATH_LIKE_KEYS:
                yield from _string_values(nested, depth + 1)
            yield from iter_pathlike_values(nested, depth + 1)
    elif isinstance(value, list):
        for nested in value:
            yield from iter_pathlike_values(nested, depth + 1)
