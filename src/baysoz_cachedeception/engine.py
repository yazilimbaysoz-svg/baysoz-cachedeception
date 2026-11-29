"""Deterministic rule evaluation over cache/origin trust boundaries.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from collections import Counter
from urllib.parse import parse_qsl

from .canonical import (
    PathView,
    canonical_headers,
    cache_key,
    effective_ttl,
    evidence,
    normalize_path,
)
from .models import (
    AnalysisConfig,
    CacheConfig,
    NormalizationPolicy,
    Probe,
    Route,
)
from .rules import RULES, Finding

_FORWARDED_HEADERS = frozenset(
    {
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-prefix",
        "x-original-url",
        "x-rewrite-url",
    }
)
_CREDENTIAL_HEADERS = ("authorization", "cookie")
_METHOD_SWITCHES = frozenset({"_method", "x-http-method-override"})


def _route_target(path: str, policy: NormalizationPolicy) -> str:
    return normalize_path(path, policy).canonical.rstrip("/") or "/"


def match_route(
    path: str, routes: tuple[Route, ...], policy: NormalizationPolicy
) -> tuple[Route | None, PathView]:
    """Resolve the origin route for a request target under a policy."""
    view = normalize_path(path, policy)
    target = view.canonical.rstrip("/") or "/"
    exact: list[Route] = []
    prefixes: list[Route] = []
    for route in routes:
        route_target = _route_target(route.path, policy)
        if route_target == target:
            exact.append(route)
        elif route_target != "/" and target.startswith(f"{route_target}/"):
            prefixes.append(route)
    candidates = exact or prefixes
    if not candidates:
        return None, view
    return max(candidates, key=lambda route: len(route.path)), view


def _cache_route(
    canonical_path: str, cache: CacheConfig, routes: tuple[Route, ...]
) -> Route | None:
    policy = NormalizationPolicy(
        decode_percent_encoding=False,
        decode_encoded_separators=False,
        resolve_dot_segments=False,
        merge_slashes=False,
        strip_trailing_slash=False,
        case_sensitive_path=cache.normalization.case_sensitive_path,
        parse_semicolon_params=False,
    )
    route, _ = match_route(canonical_path, routes, policy)
    return route


def _cacheable(config: AnalysisConfig, route: Route, probe: Probe) -> bool:
    if probe.method not in config.cache.cacheable_methods:
        return False
    canonical = normalize_path(probe.path, config.cache.normalization).canonical.lower()
    if any(canonical.startswith(path.lower()) for path in config.cache.bypass_paths):
        return False
    if route.no_store and config.cache.honor_no_store:
        return False
    return True


def _keyed_headers(cache: CacheConfig) -> frozenset[str]:
    return frozenset(
        part[len("header:") :]
        for part in cache.key_parts
        if part.startswith("header:")
    )


def _make_finding(
    rule_id: str,
    probe: Probe,
    route: Route,
    witness: dict[str, str],
    extra: dict[str, str],
) -> Finding:
    spec = RULES[rule_id]
    merged = dict(witness)
    merged.update(extra)
    return Finding(
        rule_id=rule_id,
        probe_id=probe.id,
        route=route.name,
        title=spec.summary,
        evidence=dict(sorted(merged.items())),
        remediation=spec.remediation,
    )


def analyze_config(config: AnalysisConfig) -> list[Finding]:
    """Evaluate all rules and return deterministic, sorted findings."""
    findings: list[Finding] = []
    cache = config.cache
    keyed_headers = _keyed_headers(cache)
    vary_and_key = cache.vary_headers | keyed_headers

    for probe in config.probes:
        key = cache_key(probe, cache)
        route, origin_view = match_route(
            probe.path, config.routes, config.origin_normalization
        )
        if route is None:
            continue
        cached_route = _cache_route(key.path.canonical, cache, config.routes)
        cacheable = _cacheable(config, route, probe)
        ttl = effective_ttl(cache, route.max_ttl_seconds, route.ttl_override)
        witness = evidence(
            probe_path=probe.path,
            probe_query=probe.query,
            probe_headers=canonical_headers(probe.headers),
            cache_profile=cache.profile,
            cache_key=key.raw,
            cache_key_sha256=key.digest,
            canonical_cache_path=key.path.canonical,
            canonical_origin_path=origin_view.canonical,
            route=route.name,
            sensitivity=route.sensitivity,
            ttl_seconds=ttl,
            evidence_flags=key.flags,
        )

        if cacheable and route.sensitivity in {"private", "internal"} and ttl > 0:
            findings.append(_make_finding("CACHE-001", probe, route, witness, {}))

        if cacheable and route.auth != "none":
            missing = [
                header
                for header in _CREDENTIAL_HEADERS
                if header in key.headers and header not in vary_and_key
            ]
            if missing:
                findings.append(
                    _make_finding(
                        "CACHE-002",
                        probe,
                        route,
                        witness,
                        {"missing_credential_boundaries": ", ".join(missing)},
                    )
                )

        if cached_route is not None and cached_route.name != route.name:
            findings.append(
                _make_finding(
                    "CACHE-003",
                    probe,
                    route,
                    witness,
                    {
                        "cache_route": cached_route.name,
                        "origin_route": route.name,
                    },
                )
            )

        if (
            cacheable
            and route.sensitivity != "public"
            and key.path.extension in cache.static_extensions
        ):
            findings.append(
                _make_finding(
                    "CACHE-004",
                    probe,
                    route,
                    witness,
                    {
                        "static_extension": str(key.path.extension),
                        "static_extensions": ",".join(sorted(cache.static_extensions)),
                    },
                )
            )

        if not cache.strip_forwarded_headers:
            present = sorted(set(key.headers) & _FORWARDED_HEADERS)
            unkeyed = [name for name in present if name not in vary_and_key]
            if unkeyed:
                findings.append(
                    _make_finding(
                        "CACHE-005",
                        probe,
                        route,
                        witness,
                        {"unkeyed_forwarded_headers": ", ".join(unkeyed)},
                    )
                )

        dropped_semantic = sorted(
            set(name.lower() for name in key.query.ignored)
            & set(name.lower() for name in route.uses_query_params)
        )
        if dropped_semantic:
            findings.append(
                _make_finding(
                    "CACHE-006",
                    probe,
                    route,
                    witness,
                    {"dropped_semantic_parameters": ", ".join(dropped_semantic)},
                )
            )

        if cacheable and route.emits_set_cookie and cache.store_set_cookie:
            findings.append(_make_finding("CACHE-007", probe, route, witness, {}))

        if (
            "accept-encoding" in route.response_vary
            and "accept-encoding" in key.headers
            and "accept-encoding" not in vary_and_key
        ):
            findings.append(
                _make_finding(
                    "CACHE-008",
                    probe,
                    route,
                    witness,
                    {"negotiation_header": "Accept-Encoding"},
                )
            )

        if (
            cacheable
            and route.max_ttl_seconds > 0
            and ttl > route.max_ttl_seconds
        ):
            findings.append(
                _make_finding(
                    "CACHE-009",
                    probe,
                    route,
                    witness,
                    {
                        "route_ttl_budget": str(route.max_ttl_seconds),
                        "configured_ttl": str(ttl),
                    },
                )
            )

        raw_host = key.headers.get("host", cache.host)
        normalized_host = raw_host.rstrip(".").lower()
        if (
            normalized_host == cache.host.lower()
            and raw_host != cache.host
            and "host" not in cache.key_parts
        ):
            findings.append(
                _make_finding(
                    "CACHE-010",
                    probe,
                    route,
                    witness,
                    {
                        "observed_host": raw_host,
                        "canonical_host": cache.host,
                    },
                )
            )

        duplicate_counts = Counter(key.query.params)
        ambiguous = sorted(
            name
            for name, count in duplicate_counts.items()
            if count > 1 and name.lower() in route.uses_query_params
        )
        if ambiguous:
            findings.append(
                _make_finding(
                    "CACHE-011",
                    probe,
                    route,
                    witness,
                    {"ambiguous_parameters": ", ".join(ambiguous)},
                )
            )

        traversal_evidence = {"dot-segment", "encoded-separator"} & set(
            key.path.flags
        )
        if (
            traversal_evidence
            and origin_view.canonical != key.path.canonical
            and route.sensitivity != "public"
        ):
            findings.append(
                _make_finding(
                    "CACHE-012",
                    probe,
                    route,
                    witness,
                    {
                        "cache_resolution": key.path.canonical,
                        "origin_resolution": origin_view.canonical,
                    },
                )
            )

        query_names = {name.lower() for name, _ in parse_qsl(probe.query)}
        method_switch = sorted(
            name
            for name in (set(key.headers) | query_names) & _METHOD_SWITCHES
        )
        if method_switch and not cache.strip_method_override:
            findings.append(
                _make_finding(
                    "CACHE-013",
                    probe,
                    route,
                    witness,
                    {"method_switches": ", ".join(method_switch)},
                )
            )

        if cacheable and route.no_store and not cache.honor_no_store:
            findings.append(_make_finding("CACHE-014", probe, route, witness, {}))

        if cache.cache_errors and route.error_response:
            findings.append(_make_finding("CACHE-015", probe, route, witness, {}))

    return sorted(findings, key=lambda item: (item.rule_id, item.probe_id))
