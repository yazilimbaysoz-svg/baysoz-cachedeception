"""Supreme Grand Jury Tribunal fixtures and verification.

Baysöz Labs <baysozlabs@proton.me>

The tribunal executes the real engine against a deliberately unsafe cache
deployment and its hardened counterpart. It is a live correctness oracle, not
a mock: every verdict is derived from actual findings and SARIF output.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from . import ATTRIBUTION
from .engine import analyze_config
from .models import AnalysisConfig
from .profiles import profile_dict
from .rules import RULES, Finding
from .sarif import to_sarif

_ROUTES: list[dict[str, Any]] = [
    {
        "name": "account",
        "path": "/account/profile",
        "sensitivity": "private",
        "auth": "cookie",
        "no_store": True,
        "emits_set_cookie": True,
        "max_ttl_seconds": 0,
        "response_vary": ["Accept-Encoding"],
        "uses_query_params": ["debug", "view"],
    },
    {
        "name": "admin",
        "path": "/admin/reports",
        "sensitivity": "internal",
        "auth": "bearer",
        "max_ttl_seconds": 60,
        "response_vary": [],
        "uses_query_params": [],
    },
    {
        "name": "static",
        "path": "/static",
        "sensitivity": "public",
        "auth": "none",
        "max_ttl_seconds": 0,
    },
    {
        "name": "not-found",
        "path": "/error/not-found",
        "sensitivity": "public",
        "auth": "none",
        "error_response": True,
    },
]


def _probes(hardened: bool) -> list[dict[str, Any]]:
    host = "app.example.test"
    if hardened:
        return [
            {
                "id": "P01",
                "path": "/account/profile/avatar.png",
                "headers": {
                    "Host": host,
                    "Cookie": "sid=observational",
                    "Accept-Encoding": "gzip",
                },
            },
            {
                "id": "P02",
                "path": "/account/profile",
                "query": "debug=observed&utm_source=mail&view=summary",
                "headers": {"Cookie": "sid=observational"},
            },
            {
                "id": "P03",
                "path": "/static/..%2faccount/profile",
                "headers": {"Host": host},
            },
            {
                "id": "P04",
                "path": "/account/profile",
                "headers": {"X-Forwarded-Host": "edge.example.test"},
            },
            {
                "id": "P05",
                "path": "/admin/reports",
                "headers": {"Authorization": "Bearer observational"},
            },
            {
                "id": "P06",
                "path": "/admin/reports",
                "query": "_method=OVERRIDE",
                "headers": {"X-HTTP-Method-Override": "POST"},
            },
            {"id": "P07", "path": "/error/not-found", "headers": {}},
        ]
    return [
        {
            "id": "P01",
            "path": "/account/profile/avatar.png",
            "headers": {
                "Host": host,
                "Cookie": "sid=observational",
                "Accept-Encoding": "gzip",
            },
            "note": "static suffix over private handler",
        },
        {
            "id": "P02",
            "path": "/account/profile",
            "query": "debug=1&utm_source=mail&view=summary&view=full",
            "headers": {"Cookie": "sid=observational", "Accept-Encoding": "gzip"},
            "note": "duplicate and dropped semantic parameters",
        },
        {
            "id": "P03",
            "path": "/static/..%2faccount/profile",
            "headers": {"Host": "APP.EXAMPLE.TEST."},
            "note": "encoded dot-segment normalization differential",
        },
        {
            "id": "P04",
            "path": "/account/profile",
            "headers": {
                "Host": host,
                "X-Forwarded-Host": "attacker.example.test",
                "Accept-Encoding": "gzip",
            },
            "note": "unkeyed forwarded host",
        },
        {
            "id": "P05",
            "path": "/admin/reports",
            "headers": {"Authorization": "Bearer observational"},
            "note": "internal route with excessive TTL",
        },
        {
            "id": "P06",
            "path": "/admin/reports",
            "query": "_method=OVERRIDE",
            "headers": {
                "Authorization": "Bearer observational",
                "X-HTTP-Method-Override": "POST",
            },
            "note": "unkeyed method override",
        },
        {
            "id": "P07",
            "path": "/error/not-found",
            "headers": {},
            "note": "cacheable error response",
        },
    ]


def unsafe_config() -> AnalysisConfig:
    """Build the adversarial deployment used by the tribunal."""
    cache = profile_dict(
        "cloudflare",
        host="app.example.test",
        key_parts=["scheme", "path", "query"],
        default_ttl_seconds=600,
        ignored_query_params=["utm_source", "debug"],
        vary_headers=[],
        honor_no_store=False,
        store_set_cookie=True,
        cache_errors=True,
        strip_forwarded_headers=False,
        strip_method_override=False,
    )
    return AnalysisConfig.from_dict(
        {
            "attribution": ATTRIBUTION,
            "name": "tribunal-unsafe",
            "cache": cache,
            "routes": _ROUTES,
            "probes": _probes(hardened=False),
        }
    )


def hardened_config() -> AnalysisConfig:
    """Build the corrected deployment that must produce zero findings."""
    cache = profile_dict(
        "azure-front-door",
        host="app.example.test",
        key_parts=[
            "scheme",
            "host",
            "path",
            "query",
            "header:cookie",
            "header:authorization",
            "header:x-forwarded-host",
        ],
        ignored_query_params=[],
        vary_headers=[
            "accept-encoding",
            "cookie",
            "authorization",
            "x-forwarded-host",
        ],
        default_ttl_seconds=0,
        static_extensions=[],
        honor_no_store=True,
        store_set_cookie=False,
        strip_forwarded_headers=True,
        strip_method_override=True,
        cache_errors=False,
    )
    routes = [{**route, "no_store": True} for route in _ROUTES]
    return AnalysisConfig.from_dict(
        {
            "attribution": ATTRIBUTION,
            "name": "tribunal-hardened",
            "cache": cache,
            "routes": routes,
            "probes": _probes(hardened=True),
        }
    )


@dataclass(frozen=True)
class Verdict:
    """One justice's decision, backed by measured engine output."""

    justice: str
    passed: bool
    detail: str


def _coverage_verdict(findings: list[Finding]) -> Verdict:
    triggered = {finding.rule_id for finding in findings}
    missing = sorted(set(RULES) - triggered)
    return Verdict(
        "Coverage Justice",
        not missing,
        (
            f"{len(triggered)}/{len(RULES)} rules triggered on live adversarial input"
            if not missing
            else f"untriggered rules: {', '.join(missing)}"
        ),
    )


def _evidence_verdict(
    findings: list[Finding], config: AnalysisConfig
) -> Verdict:
    sarif = to_sarif(findings, config)
    results = sarif["runs"][0]["results"]
    probe_ids = {probe.id for probe in config.probes}
    malformed = [
        finding.fingerprint
        for finding in findings
        if not finding.evidence
        or not finding.remediation
        or finding.probe_id not in probe_ids
        or len(finding.fingerprint) != 64
        or "cache_key_sha256" not in finding.evidence
    ]
    passed = not malformed and len(results) == len(findings)
    detail = (
        f"{len(results)} SARIF results match {len(findings)} findings; "
        "all witnesses and fingerprints well-formed"
        if passed
        else f"{len(malformed)} malformed witnesses or SARIF count mismatch"
    )
    return Verdict("Evidence Justice", passed, detail)


def _remediation_verdict(findings: list[Finding]) -> Verdict:
    hardened = analyze_config(hardened_config())
    rerun = analyze_config(unsafe_config())
    stable = [(item.rule_id, item.fingerprint) for item in findings] == [
        (item.rule_id, item.fingerprint) for item in rerun
    ]
    passed = not hardened and stable
    detail = (
        "hardened deployment: 0 findings; unsafe rerun deterministic"
        if passed
        else f"hardened findings={len(hardened)}, deterministic={stable}"
    )
    return Verdict("Remediation Justice", passed, detail)


def run_tribunal() -> tuple[list[Verdict], list[Finding]]:
    """Execute all justices against real engine output."""
    config = unsafe_config()
    findings = analyze_config(config)
    verdicts = [
        _coverage_verdict(findings),
        _evidence_verdict(findings, config),
        _remediation_verdict(findings),
    ]
    return verdicts, findings


def render_tribunal(verdicts: list[Verdict], findings: list[Finding]) -> str:
    """Render the tribunal transcript as deterministic text."""
    lines = [
        "Supreme Grand Jury Tribunal — baysoz-cachedeception",
        ATTRIBUTION,
        f"live findings examined: {len(findings)}",
    ]
    for verdict in verdicts:
        decision = "PASS" if verdict.passed else "FAIL"
        lines.append(f"{verdict.justice}: {decision} — {verdict.detail}")
    unanimous = all(verdict.passed for verdict in verdicts)
    lines.append(
        "VERDICT: UNANIMOUS PASS" if unanimous else "VERDICT: NOT UNANIMOUS"
    )
    return "\n".join(lines)


def tribunal_json(verdicts: list[Verdict], findings: list[Finding]) -> str:
    """Render the tribunal transcript as JSON."""
    payload = {
        "attribution": ATTRIBUTION,
        "live_findings": len(findings),
        "verdicts": [verdict.__dict__ for verdict in verdicts],
        "unanimous": all(verdict.passed for verdict in verdicts),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
