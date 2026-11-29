"""Cache-profile templates used as starting points for audits.

Baysöz Labs <baysozlabs@proton.me>

Profiles are test models, not authoritative vendor defaults. Operators must
confirm each modeled behavior against their live deployment before relying on
a result; overrides always win over template values.
"""

from __future__ import annotations

from .models import CacheConfig

_BASE: dict[str, object] = {
    "profile": "custom",
    "host": "origin.example.test",
    "scheme": "https",
    "key_parts": ["scheme", "host", "path", "query"],
    "ignored_query_params": [],
    "normalization": {
        "decode_percent_encoding": True,
        "decode_encoded_separators": False,
        "resolve_dot_segments": False,
        "merge_slashes": False,
        "strip_trailing_slash": False,
        "case_sensitive_path": True,
        "parse_semicolon_params": False,
    },
    "vary_headers": ["accept-encoding"],
    "default_ttl_seconds": 0,
    "cacheable_methods": ["GET", "HEAD"],
    "bypass_paths": [],
    "static_extensions": [".css", ".js", ".png", ".jpg", ".svg"],
    "honor_no_store": True,
    "store_set_cookie": False,
    "strip_forwarded_headers": False,
    "strip_method_override": False,
    "cache_errors": False,
    "key_joiner": "|",
}

_TEMPLATES: dict[str, dict[str, object]] = {
    "cloudflare": {
        "ignored_query_params": ["utm_source", "utm_medium", "utm_campaign"],
        "normalization": {
            "decode_percent_encoding": True,
            "decode_encoded_separators": False,
            "resolve_dot_segments": False,
            "merge_slashes": False,
            "strip_trailing_slash": False,
            "case_sensitive_path": True,
            "parse_semicolon_params": False,
        },
    },
    "fastly": {
        "key_parts": ["scheme", "host", "path", "query"],
        "normalization": {
            "decode_percent_encoding": True,
            "decode_encoded_separators": False,
            "resolve_dot_segments": False,
            "merge_slashes": False,
            "strip_trailing_slash": False,
            "case_sensitive_path": True,
            "parse_semicolon_params": True,
        },
    },
    "nginx": {
        "key_parts": ["scheme", "host", "path", "query"],
        "key_joiner": "",
        "normalization": {
            "decode_percent_encoding": True,
            "decode_encoded_separators": True,
            "resolve_dot_segments": True,
            "merge_slashes": False,
            "strip_trailing_slash": False,
            "case_sensitive_path": True,
            "parse_semicolon_params": False,
        },
    },
    "varnish": {
        "key_parts": ["host", "path", "query"],
        "key_joiner": "|",
        "normalization": {
            "decode_percent_encoding": True,
            "decode_encoded_separators": True,
            "resolve_dot_segments": True,
            "merge_slashes": False,
            "strip_trailing_slash": False,
            "case_sensitive_path": True,
            "parse_semicolon_params": False,
        },
    },
    "akamai": {
        "key_parts": ["scheme", "host", "path", "query"],
        "normalization": {
            "decode_percent_encoding": True,
            "decode_encoded_separators": False,
            "resolve_dot_segments": False,
            "merge_slashes": False,
            "strip_trailing_slash": True,
            "case_sensitive_path": True,
            "parse_semicolon_params": False,
        },
    },
    "azure-front-door": {
        "key_parts": ["scheme", "host", "path", "query"],
        "normalization": {
            "decode_percent_encoding": True,
            "decode_encoded_separators": True,
            "resolve_dot_segments": True,
            "merge_slashes": True,
            "strip_trailing_slash": False,
            "case_sensitive_path": False,
            "parse_semicolon_params": False,
        },
    },
    "squid": {
        "key_parts": ["scheme", "host", "path", "query"],
        "normalization": {
            "decode_percent_encoding": False,
            "decode_encoded_separators": False,
            "resolve_dot_segments": False,
            "merge_slashes": False,
            "strip_trailing_slash": False,
            "case_sensitive_path": True,
            "parse_semicolon_params": False,
        },
    },
}


def profile_names() -> tuple[str, ...]:
    """Return the sorted list of bundled profile names."""
    return tuple(sorted(_TEMPLATES))


def profile_dict(name: str, **overrides: object) -> dict[str, object]:
    """Return a mutable profile description with overrides applied."""
    if name not in _TEMPLATES:
        raise ValueError(f"unknown cache profile: {name}")
    merged: dict[str, object] = dict(_BASE)
    merged.update(_TEMPLATES[name])
    merged["profile"] = name
    merged.update(overrides)
    return merged


def build_profile(name: str, **overrides: object) -> CacheConfig:
    """Build a validated cache configuration from a named template."""
    return CacheConfig.from_dict(profile_dict(name, **overrides))
