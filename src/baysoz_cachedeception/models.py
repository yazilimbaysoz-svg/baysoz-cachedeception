"""Validated configuration model for the cache oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import ATTRIBUTION

_BASE_KEY_PARTS = frozenset(
    {"scheme", "host", "port", "path", "query", "method", "user"}
)
_SENSITIVITIES = frozenset({"public", "internal", "private"})
_AUTH_MODES = frozenset({"none", "cookie", "bearer"})
_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "DELETE"})


class ConfigError(ValueError):
    """Raised when a deployment description is invalid."""


def _as_object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{label} must be a JSON object")
    return value


def _as_string(value: Any, label: str, default: str = "") -> str:
    if value is None:
        return default
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{label} must be a non-empty string")
    return value.strip()


def _as_text(value: Any, label: str, default: str = "") -> str:
    if value is None:
        return default
    if not isinstance(value, str):
        raise ConfigError(f"{label} must be a string")
    return value.strip()


def _as_bool(value: Any, label: str, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ConfigError(f"{label} must be a boolean")
    return value


def _as_int(value: Any, label: str, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ConfigError(f"{label} must be a non-negative integer")
    return value


def _as_string_tuple(value: Any, label: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ConfigError(f"{label} must be a JSON array")
    result = []
    for index, item in enumerate(value):
        result.append(_as_string(item, f"{label}[{index}]"))
    return tuple(result)


def _as_string_set(value: Any, label: str) -> frozenset[str]:
    return frozenset(item.lower() for item in _as_string_tuple(value, label))


def _lower_tuple(value: Any, label: str) -> tuple[str, ...]:
    return tuple(item.lower() for item in _as_string_tuple(value, label))


@dataclass(frozen=True)
class NormalizationPolicy:
    """Deterministic URL-normalization semantics at one trust boundary."""

    decode_percent_encoding: bool = True
    decode_encoded_separators: bool = False
    resolve_dot_segments: bool = True
    merge_slashes: bool = False
    strip_trailing_slash: bool = False
    case_sensitive_path: bool = True
    parse_semicolon_params: bool = False

    @classmethod
    def from_dict(cls, raw: Any) -> NormalizationPolicy:
        """Build a policy, rejecting unknown or badly typed options."""
        data = _as_object(raw if raw is not None else {}, "normalization")
        allowed = set(cls.__dataclass_fields__)
        unknown = sorted(set(data) - allowed)
        if unknown:
            raise ConfigError(f"unknown normalization options: {unknown}")
        defaults = cls()
        return cls(
            decode_percent_encoding=_as_bool(
                data.get("decode_percent_encoding"),
                "normalization.decode_percent_encoding",
                defaults.decode_percent_encoding,
            ),
            decode_encoded_separators=_as_bool(
                data.get("decode_encoded_separators"),
                "normalization.decode_encoded_separators",
                defaults.decode_encoded_separators,
            ),
            resolve_dot_segments=_as_bool(
                data.get("resolve_dot_segments"),
                "normalization.resolve_dot_segments",
                defaults.resolve_dot_segments,
            ),
            merge_slashes=_as_bool(
                data.get("merge_slashes"),
                "normalization.merge_slashes",
                defaults.merge_slashes,
            ),
            strip_trailing_slash=_as_bool(
                data.get("strip_trailing_slash"),
                "normalization.strip_trailing_slash",
                defaults.strip_trailing_slash,
            ),
            case_sensitive_path=_as_bool(
                data.get("case_sensitive_path"),
                "normalization.case_sensitive_path",
                defaults.case_sensitive_path,
            ),
            parse_semicolon_params=_as_bool(
                data.get("parse_semicolon_params"),
                "normalization.parse_semicolon_params",
                defaults.parse_semicolon_params,
            ),
        )


@dataclass(frozen=True)
class CacheConfig:
    """Operator-declared cache behavior under test."""

    profile: str
    host: str
    scheme: str
    key_parts: tuple[str, ...]
    ignored_query_params: frozenset[str]
    normalization: NormalizationPolicy
    vary_headers: frozenset[str]
    default_ttl_seconds: int
    cacheable_methods: frozenset[str]
    bypass_paths: tuple[str, ...]
    static_extensions: frozenset[str]
    honor_no_store: bool
    store_set_cookie: bool
    strip_forwarded_headers: bool
    strip_method_override: bool
    cache_errors: bool
    key_joiner: str

    @classmethod
    def from_dict(cls, raw: Any) -> CacheConfig:
        """Build and validate a cache description."""
        data = _as_object(raw, "cache")
        key_parts = tuple(
            part.lower()
            for part in _as_string_tuple(data.get("key_parts"), "cache.key_parts")
        )
        for part in key_parts:
            if part not in _BASE_KEY_PARTS and not part.startswith("header:"):
                raise ConfigError(f"unsupported cache key part: {part}")
            if part.startswith("header:") and len(part) == len("header:"):
                raise ConfigError("header key part requires a header name")
        joiner = _as_text(data.get("key_joiner"), "cache.key_joiner", "|")
        if len(joiner) > 8:
            raise ConfigError("cache.key_joiner must be at most 8 characters")
        raw_extensions = _as_string_set(
            data.get("static_extensions"), "cache.static_extensions"
        )
        extensions = frozenset(
            item if item.startswith(".") else f".{item}"
            for item in raw_extensions
        )
        methods = frozenset(
            item.upper()
            for item in _as_string_set(
                data.get("cacheable_methods"), "cache.cacheable_methods"
            )
        )
        unknown_methods = methods - _METHODS
        if unknown_methods:
            raise ConfigError(
                f"unsupported cacheable methods: {sorted(unknown_methods)}"
            )
        return cls(
            profile=_as_string(data.get("profile"), "cache.profile", "custom"),
            host=_as_string(data.get("host"), "cache.host", "origin.example.test"),
            scheme=_as_string(data.get("scheme"), "cache.scheme", "https").lower(),
            key_parts=key_parts,
            ignored_query_params=_as_string_set(
                data.get("ignored_query_params"), "cache.ignored_query_params"
            ),
            normalization=NormalizationPolicy.from_dict(data.get("normalization")),
            vary_headers=_as_string_set(data.get("vary_headers"), "cache.vary_headers"),
            default_ttl_seconds=_as_int(
                data.get("default_ttl_seconds"), "cache.default_ttl_seconds", 0
            ),
            cacheable_methods=methods or frozenset({"GET", "HEAD"}),
            bypass_paths=_lower_tuple(data.get("bypass_paths"), "cache.bypass_paths"),
            static_extensions=extensions,
            honor_no_store=_as_bool(
                data.get("honor_no_store"), "cache.honor_no_store", True
            ),
            store_set_cookie=_as_bool(
                data.get("store_set_cookie"), "cache.store_set_cookie", False
            ),
            strip_forwarded_headers=_as_bool(
                data.get("strip_forwarded_headers"),
                "cache.strip_forwarded_headers",
                False,
            ),
            strip_method_override=_as_bool(
                data.get("strip_method_override"), "cache.strip_method_override", False
            ),
            cache_errors=_as_bool(
                data.get("cache_errors"), "cache.cache_errors", False
            ),
            key_joiner=joiner,
        )


@dataclass(frozen=True)
class Route:
    """Origin-side route contract, including its response sensitivity."""

    name: str
    path: str
    sensitivity: str
    auth: str
    max_ttl_seconds: int
    no_store: bool
    emits_set_cookie: bool
    response_vary: tuple[str, ...]
    uses_query_params: tuple[str, ...]
    error_response: bool
    ttl_override: int | None

    @classmethod
    def from_dict(cls, raw: Any, index: int) -> Route:
        """Build and validate one route."""
        data = _as_object(raw, f"routes[{index}]")
        sensitivity = _as_string(
            data.get("sensitivity"), f"routes[{index}].sensitivity", "public"
        ).lower()
        auth = _as_string(data.get("auth"), f"routes[{index}].auth", "none").lower()
        if sensitivity not in _SENSITIVITIES:
            raise ConfigError(f"routes[{index}].sensitivity is invalid: {sensitivity}")
        if auth not in _AUTH_MODES:
            raise ConfigError(f"routes[{index}].auth is invalid: {auth}")
        override = data.get("ttl_override")
        if override is not None and (
            isinstance(override, bool) or not isinstance(override, int) or override < 0
        ):
            raise ConfigError(f"routes[{index}].ttl_override is invalid")
        return cls(
            name=_as_string(
                data.get("name"), f"routes[{index}].name", f"route-{index}"
            ),
            path=_as_string(data.get("path"), f"routes[{index}].path"),
            sensitivity=sensitivity,
            auth=auth,
            max_ttl_seconds=_as_int(
                data.get("max_ttl_seconds"), f"routes[{index}].max_ttl_seconds", 0
            ),
            no_store=_as_bool(data.get("no_store"), f"routes[{index}].no_store", False),
            emits_set_cookie=_as_bool(
                data.get("emits_set_cookie"), f"routes[{index}].emits_set_cookie", False
            ),
            response_vary=_lower_tuple(
                data.get("response_vary"), f"routes[{index}].response_vary"
            ),
            uses_query_params=_lower_tuple(
                data.get("uses_query_params"), f"routes[{index}].uses_query_params"
            ),
            error_response=_as_bool(
                data.get("error_response"), f"routes[{index}].error_response", False
            ),
            ttl_override=override,
        )


@dataclass(frozen=True)
class Probe:
    """One adversarial request representing a cache/origin disagreement."""

    id: str
    path: str
    query: str
    headers: dict[str, str]
    method: str
    actor: str
    note: str

    @classmethod
    def from_dict(cls, raw: Any, index: int) -> Probe:
        """Build and validate one probe."""
        data = _as_object(raw, f"probes[{index}]")
        raw_headers = _as_object(data.get("headers") or {}, f"probes[{index}].headers")
        headers: dict[str, str] = {}
        for name, value in raw_headers.items():
            if not isinstance(value, str):
                raise ConfigError(f"probes[{index}].headers values must be strings")
            headers[name.strip().lower()] = value.strip()
        method = _as_string(
            data.get("method"), f"probes[{index}].method", "GET"
        ).upper()
        if method not in _METHODS:
            raise ConfigError(f"probes[{index}].method is invalid: {method}")
        return cls(
            id=_as_string(data.get("id"), f"probes[{index}].id", f"probe-{index}"),
            path=_as_string(data.get("path"), f"probes[{index}].path", "/"),
            query=_as_text(data.get("query"), f"probes[{index}].query"),
            headers=headers,
            method=method,
            actor=_as_string(data.get("actor"), f"probes[{index}].actor", "observer"),
            note=_as_text(data.get("note"), f"probes[{index}].note"),
        )


@dataclass(frozen=True)
class AnalysisConfig:
    """Complete, immutable input to the oracle."""

    name: str
    cache: CacheConfig
    origin_normalization: NormalizationPolicy
    routes: tuple[Route, ...]
    probes: tuple[Probe, ...]

    @classmethod
    def from_dict(cls, raw: Any) -> AnalysisConfig:
        """Validate a full deployment description."""
        data = _as_object(raw, "configuration")
        attribution = _as_text(data.get("attribution"), "attribution")
        if attribution and attribution != ATTRIBUTION:
            raise ConfigError(f"attribution must be {ATTRIBUTION!r}")
        raw_routes = data.get("routes")
        raw_probes = data.get("probes")
        if not isinstance(raw_routes, list) or not raw_routes:
            raise ConfigError("routes must be a non-empty JSON array")
        if not isinstance(raw_probes, list) or not raw_probes:
            raise ConfigError("probes must be a non-empty JSON array")
        routes = tuple(Route.from_dict(item, i) for i, item in enumerate(raw_routes))
        probes = tuple(Probe.from_dict(item, i) for i, item in enumerate(raw_probes))
        route_names = [route.name for route in routes]
        probe_ids = [probe.id for probe in probes]
        if len(set(route_names)) != len(route_names):
            raise ConfigError("route names must be unique")
        if len(set(probe_ids)) != len(probe_ids):
            raise ConfigError("probe ids must be unique")
        return cls(
            name=_as_string(data.get("name"), "name", "unnamed-deployment"),
            cache=CacheConfig.from_dict(data.get("cache")),
            origin_normalization=NormalizationPolicy.from_dict(
                data.get("origin_normalization")
                or {
                    "decode_percent_encoding": True,
                    "decode_encoded_separators": True,
                    "resolve_dot_segments": True,
                    "merge_slashes": False,
                    "strip_trailing_slash": False,
                    "case_sensitive_path": True,
                    "parse_semicolon_params": False,
                }
            ),
            routes=routes,
            probes=probes,
        )


def load_config(path: str | Path) -> AnalysisConfig:
    """Read and validate a JSON deployment description from disk."""
    try:
        content = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read configuration: {exc}") from exc
    try:
        raw = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON: {exc}") from exc
    return AnalysisConfig.from_dict(raw)
