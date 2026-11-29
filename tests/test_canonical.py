"""Canonicalization tests — Baysöz Labs <baysozlabs@proton.me>."""

from baysoz_cachedeception.canonical import canonical_query, cache_key, normalize_path
from baysoz_cachedeception.models import NormalizationPolicy
from baysoz_cachedeception.profiles import build_profile
from baysoz_cachedeception.tribunal import unsafe_config

STRICT = NormalizationPolicy(
    decode_percent_encoding=True,
    decode_encoded_separators=False,
    resolve_dot_segments=False,
)
DECODING = NormalizationPolicy(
    decode_percent_encoding=True,
    decode_encoded_separators=True,
    resolve_dot_segments=True,
)


def test_encoded_slash_is_not_a_separator_in_strict_mode() -> None:
    view = normalize_path("/static/..%2faccount/profile", STRICT)
    assert view.canonical == "/static/..%2Faccount/profile"
    assert "encoded-separator" in view.flags


def test_encoded_slash_resolves_when_boundary_decodes_it() -> None:
    view = normalize_path("/static/..%2faccount/profile", DECODING)
    assert view.canonical == "/account/profile"


def test_dot_segments_and_slashes_are_normalized() -> None:
    policy = NormalizationPolicy(
        decode_percent_encoding=False,
        resolve_dot_segments=True,
        merge_slashes=True,
        strip_trailing_slash=True,
        case_sensitive_path=False,
    )
    view = normalize_path("/Account//settings/../profile/", policy)
    assert view.canonical == "/account/profile"
    assert "dot-segment" in view.flags
    assert "merged-slashes" in view.flags


def test_semicolon_parameters_are_stripped_when_enabled() -> None:
    policy = NormalizationPolicy(
        decode_percent_encoding=False, parse_semicolon_params=True
    )
    view = normalize_path("/account;jsessionid=abc/profile", policy)
    assert view.canonical == "/account/profile"
    assert "semicolon-params-stripped" in view.flags


def test_query_canonicalization_drops_ignored_params_and_sorts() -> None:
    view = canonical_query("b=2&utm_source=mail&a=1", frozenset({"utm_source"}))
    assert view.canonical == "a=1&b=2"
    assert view.ignored == ("utm_source",)
    assert view.params == ("b", "a")


def test_query_detects_duplicate_parameters() -> None:
    view = canonical_query("view=a&view=b", frozenset())
    assert "duplicate-query-parameter" in view.flags


def test_cache_key_is_stable_and_separates_distinct_probes() -> None:
    config = unsafe_config()
    cache = config.cache
    first = cache_key(config.probes[0], cache)
    second = cache_key(config.probes[0], cache)
    third = cache_key(config.probes[3], cache)
    assert first.digest == second.digest
    assert first.digest != third.digest
    assert len(first.digest) == 64


def test_profile_templates_build_validated_configs() -> None:
    for name in (
        "cloudflare",
        "fastly",
        "nginx",
        "varnish",
        "akamai",
        "azure-front-door",
        "squid",
    ):
        cache = build_profile(name, host="edge.example.test")
        assert cache.host == "edge.example.test"
        assert cache.key_parts
