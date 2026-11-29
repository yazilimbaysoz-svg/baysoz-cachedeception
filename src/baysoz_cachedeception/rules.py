"""Rule catalog and immutable finding model.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import Any

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass(frozen=True)
class RuleSpec:
    """Static metadata for one deterministic check."""

    id: str
    name: str
    summary: str
    severity: str
    remediation: str
    tags: tuple[str, ...]


RULES: dict[str, RuleSpec] = {
    rule.id: rule
    for rule in (
        RuleSpec(
            "CACHE-001",
            "SensitiveResponseCacheable",
            "A private or internal origin response can enter a shared cache.",
            "high",
            "Bypass the cache for authenticated routes and emit Cache-Control: "
            "private, no-store at the origin and edge.",
            ("cache-deception", "confidentiality", "owasp"),
        ),
        RuleSpec(
            "CACHE-002",
            "UnkeyedCredentialBoundary",
            "Credential-bearing requests share a key with unauthenticated requests.",
            "high",
            "Add Cookie and Authorization to the cache key or force a cache "
            "bypass for authenticated routes.",
            ("session-isolation", "key-design", "confidentiality"),
        ),
        RuleSpec(
            "CACHE-003",
            "NormalizationBoundaryMismatch",
            "Cache and origin canonicalize a probe to different routes.",
            "critical",
            "Use identical path normalization at the edge and origin, or send "
            "the cache-canonical form upstream.",
            ("normalization", "path-traversal", "parser-differential"),
        ),
        RuleSpec(
            "CACHE-004",
            "StaticSuffixDeception",
            "A sensitive handler is reachable through a static-looking path suffix.",
            "high",
            "Reject unknown path_info and derive cache eligibility from route "
            "policy rather than file extension.",
            ("web-cache-deception", "path-info", "confidentiality"),
        ),
        RuleSpec(
            "CACHE-005",
            "UnkeyedForwardedHeader",
            "An origin-sensitive forwarding header can change a cached response.",
            "high",
            "Overwrite or strip X-Forwarded-* and URL-rewrite headers at the "
            "edge, or include the normalized value in the key and Vary.",
            ("cache-poisoning", "unkeyed-input", "header-smuggling"),
        ),
        RuleSpec(
            "CACHE-006",
            "DroppedSemanticQueryParameter",
            "A query parameter removed from the key still influences the origin.",
            "high",
            "Strip the parameter before forwarding it upstream or include it "
            "in the key after allowlisting.",
            ("key-design", "parameter-cloaking", "cache-poisoning"),
        ),
        RuleSpec(
            "CACHE-007",
            "SetCookieStored",
            "A cached response can carry a session-setting header to other clients.",
            "high",
            "Remove Set-Cookie on shared-cache hits and mark authenticated "
            "responses private.",
            ("session-isolation", "response-policy", "confidentiality"),
        ),
        RuleSpec(
            "CACHE-008",
            "MissingEncodingVary",
            "Content negotiation changes the body but is absent from Vary.",
            "medium",
            "Add Accept-Encoding to Vary and to the key or normalize encoding "
            "at the edge.",
            ("vary", "content-negotiation", "integrity"),
        ),
        RuleSpec(
            "CACHE-009",
            "TtlExceedsRouteBudget",
            "Configured lifetime exceeds the sensitivity budget of the route.",
            "high",
            "Set a per-route TTL ceiling and reject edge rules above it in CI.",
            ("ttl", "policy-drift", "stale-data"),
        ),
        RuleSpec(
            "CACHE-010",
            "UnkeyedHostVariance",
            "Equivalent but non-identical Host values collide in the cache key.",
            "medium",
            "Normalize Host at the edge, key on the canonical host, and reject "
            "unexpected virtual hosts.",
            ("host-header", "key-design", "canonicalization"),
        ),
        RuleSpec(
            "CACHE-011",
            "AmbiguousDuplicateParameter",
            "Duplicate query parameters are collapsed into one cache key.",
            "medium",
            "Reject duplicate parameter names upstream or key on the exact "
            "parameter sequence.",
            ("parameter-pollution", "key-design", "waf-bypass"),
        ),
        RuleSpec(
            "CACHE-012",
            "DotSegmentAuthBypass",
            "Dot-segment resolution differs between cache and origin on a "
            "sensitive route.",
            "critical",
            "Normalize dot segments identically on both sides and reject "
            "encoded traversal sequences.",
            ("normalization", "authorization-bypass", "path-traversal"),
        ),
        RuleSpec(
            "CACHE-013",
            "UnkeyedMethodOverride",
            "A method override can turn a cacheable GET into a state-changing "
            "origin request.",
            "high",
            "Strip method override headers and query switches at the edge; "
            "never cache overridden methods.",
            ("method-override", "cache-poisoning", "request-smuggling"),
        ),
        RuleSpec(
            "CACHE-014",
            "NoStoreIgnored",
            "An explicit no-store route is still cacheable at the edge.",
            "high",
            "Honor no-store and add the route to the cache bypass allowlist.",
            ("response-policy", "rfc-9111", "confidentiality"),
        ),
        RuleSpec(
            "CACHE-015",
            "ErrorResponseCached",
            "Error responses are cacheable, enabling cache-poisoned denial of "
            "service.",
            "medium",
            "Disable caching for 4xx and 5xx responses and cap any interim "
            "error TTL.",
            ("cpdos", "availability", "response-policy"),
        ),
    )
}


@dataclass(frozen=True)
class Finding:
    """A reproducible, evidence-backed rule violation."""

    rule_id: str
    probe_id: str
    route: str
    title: str
    evidence: dict[str, str]
    remediation: str

    @property
    def severity(self) -> str:
        """Severity inherited from the rule catalog."""
        return RULES[self.rule_id].severity

    @property
    def fingerprint(self) -> str:
        """Stable identity for suppression and diffing across scans."""
        payload = "|".join(
            [
                self.rule_id,
                self.probe_id,
                self.route,
                *(f"{key}={value}" for key, value in sorted(self.evidence.items())),
            ]
        )
        return sha256(payload.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        """JSON representation with explicit Baysöz Labs attribution."""
        return {
            "rule_id": self.rule_id,
            "probe_id": self.probe_id,
            "route": self.route,
            "severity": self.severity,
            "title": self.title,
            "evidence": dict(sorted(self.evidence.items())),
            "remediation": self.remediation,
            "fingerprint": self.fingerprint,
            "attribution": "Baysöz Labs <baysozlabs@proton.me>",
        }
