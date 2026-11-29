"""Reference path, query and header canonicalization.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from typing import Any
from urllib.parse import parse_qsl, quote, unquote

from .models import CacheConfig, NormalizationPolicy, Probe

_ENCODED_SEPARATOR = re.compile(r"%(?:2f|5c|3b|25)", re.IGNORECASE)
_SEMICOLON_TAIL = re.compile(r";[^/]*")
_SLASH_MARKER = "\x00sl\x00"
_BACKSLASH_MARKER = "\x00bs\x00"
_SEMICOLON_MARKER = "\x00sc\x00"


@dataclass(frozen=True)
class PathView:
    """The path as seen by one boundary, plus canonicalization evidence."""

    original: str
    canonical: str
    flags: tuple[str, ...]
    extension: str | None


@dataclass(frozen=True)
class QueryView:
    """The query as seen by one boundary, plus canonicalization evidence."""

    original: str
    canonical: str
    params: tuple[str, ...]
    ignored: tuple[str, ...]
    flags: tuple[str, ...]


@dataclass(frozen=True)
class CacheKey:
    """The derived cache key and all evidence used to construct it."""

    raw: str
    digest: str
    path: PathView
    query: QueryView
    headers: dict[str, str]
    flags: tuple[str, ...]


def normalize_path(path: str, policy: NormalizationPolicy) -> PathView:
    """Normalize a request target according to an explicit policy."""
    original = path
    flags: list[str] = []
    working = path if path.startswith("/") else f"/{path}"

    if _ENCODED_SEPARATOR.search(working):
        flags.append("encoded-separator")
    if policy.decode_percent_encoding:
        if not policy.decode_encoded_separators:
            working = re.sub(
                r"%(?:2f|5c|3b)",
                lambda match: {
                    "%2f": _SLASH_MARKER,
                    "%5c": _BACKSLASH_MARKER,
                    "%3b": _SEMICOLON_MARKER,
                }[match.group(0).lower()],
                working,
                flags=re.IGNORECASE,
            )
        working = unquote(working, errors="replace")
        if not policy.decode_encoded_separators:
            working = (
                working.replace(_SLASH_MARKER, "%2F")
                .replace(_BACKSLASH_MARKER, "%5C")
                .replace(_SEMICOLON_MARKER, "%3B")
            )

    if policy.parse_semicolon_params and ";" in working:
        working = _SEMICOLON_TAIL.sub("", working)
        flags.append("semicolon-params-stripped")
    elif ";" in working:
        flags.append("semicolon-param-present")

    if policy.merge_slashes and "//" in working:
        working = re.sub(r"/{2,}", "/", working)
        flags.append("merged-slashes")

    segments: list[str] = []
    for segment in working.split("/"):
        if segment == ".":
            flags.append("dot-segment")
            continue
        if segment == "..":
            flags.append("dot-segment")
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    working = "/".join(segments)

    if policy.strip_trailing_slash and len(working) > 1 and working.endswith("/"):
        working = working[:-1]
        flags.append("stripped-trailing-slash")
    if not policy.case_sensitive_path:
        working = working.lower()

    last_segment = working.rsplit("/", 1)[-1]
    extension = None
    if "." in last_segment and not last_segment.startswith("."):
        extension = f".{last_segment.rsplit('.', 1)[-1].lower()}"
    return PathView(original, working, tuple(dict.fromkeys(flags)), extension)


def canonical_query(query: str, ignored: frozenset[str]) -> QueryView:
    """Return a stable query representation with configured parameters removed."""
    flags: list[str] = []
    if _ENCODED_SEPARATOR.search(query):
        flags.append("encoded-query-separator")
    pairs = parse_qsl(query, keep_blank_values=True)
    counts = Counter(name for name, _ in pairs)
    duplicates = sorted(name for name, count in counts.items() if count > 1)
    if duplicates:
        flags.append("duplicate-query-parameter")
    kept_params: list[str] = []
    dropped: list[str] = []
    for name, _value in pairs:
        if name.lower() in ignored:
            dropped.append(name)
            continue
        kept_params.append(name)
    if dropped:
        flags.append("ignored-query-parameter")
    kept_pairs = [
        (quote(name, safe=""), quote(value, safe=""))
        for name, value in pairs
        if name.lower() not in ignored
    ]
    canonical = "&".join(f"{name}={value}" for name, value in sorted(kept_pairs))
    return QueryView(
        original=query,
        canonical=canonical,
        params=tuple(kept_params),
        ignored=tuple(sorted(set(dropped))),
        flags=tuple(dict.fromkeys(flags)),
    )


def canonical_headers(headers: dict[str, str]) -> dict[str, str]:
    """Lowercase names and collapse value whitespace deterministically."""
    result: dict[str, str] = {}
    for name, value in sorted(headers.items()):
        result[name.strip().lower()] = " ".join(value.split())
    return result


def cache_key(probe: Probe, cache: CacheConfig) -> CacheKey:
    """Derive the exact key a modeled cache layer would use for a probe."""
    path_view = normalize_path(probe.path, cache.normalization)
    query_view = canonical_query(probe.query, cache.ignored_query_params)
    headers = canonical_headers(probe.headers)
    components: list[str] = []
    for part in cache.key_parts:
        if part == "scheme":
            components.append(cache.scheme)
        elif part == "host":
            components.append(cache.host.lower())
        elif part == "port":
            components.append("443" if cache.scheme == "https" else "80")
        elif part == "path":
            components.append(path_view.canonical)
        elif part == "query":
            components.append(query_view.canonical)
        elif part == "method":
            components.append(probe.method)
        elif part == "user":
            components.append(headers.get("x-user-id", "<absent>"))
        elif part.startswith("header:"):
            name = part[len("header:") :]
            components.append(headers.get(name, "<absent>"))
    raw = cache.key_joiner.join(components)
    digest = sha256(raw.encode("utf-8")).hexdigest()
    flags = tuple(dict.fromkeys([*path_view.flags, *query_view.flags]))
    return CacheKey(raw, digest, path_view, query_view, headers, flags)


def effective_ttl(cache: CacheConfig, max_ttl: int, override: int | None) -> int:
    """Resolve the edge lifetime; route budgets are compared, not applied."""
    if override is not None:
        return override
    return cache.default_ttl_seconds


def evidence(**kwargs: Any) -> dict[str, str]:
    """Coerce witness values into a SARIF-friendly string map."""
    return {name: str(value) for name, value in sorted(kwargs.items())}
