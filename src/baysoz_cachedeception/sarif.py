"""SARIF 2.1.0 and human-readable reporting.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from typing import Any

from . import ATTRIBUTION, __version__
from .models import AnalysisConfig
from .rules import RULES, SEVERITY_ORDER, Finding

_TOOL_URI = "https://github.com/yazilimbaysoz-svg/baysoz-cachedeception"


def to_sarif(findings: list[Finding], config: AnalysisConfig) -> dict[str, Any]:
    """Render findings as deterministic SARIF 2.1.0."""
    rules = []
    for spec in RULES.values():
        rules.append(
            {
                "id": spec.id,
                "name": spec.name,
                "shortDescription": {"text": spec.summary},
                "fullDescription": {"text": spec.summary},
                "defaultConfiguration": {"level": spec.severity},
                "helpUri": f"{_TOOL_URI}#rules",
                "properties": {"tags": list(spec.tags)},
            }
        )
    results = []
    for finding in findings:
        spec = RULES[finding.rule_id]
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": finding.severity,
                "message": {"text": finding.title},
                "logicalLocations": [
                    {
                        "name": finding.route,
                        "fullyQualifiedName": f"{config.name}:{finding.route}",
                        "kind": "http-route",
                    }
                ],
                "properties": {
                    "probeId": finding.probe_id,
                    "attribution": ATTRIBUTION,
                    "evidence": dict(sorted(finding.evidence.items())),
                    "remediation": finding.remediation,
                },
                "partialFingerprints": {"baysozCacheKeyV1": finding.fingerprint},
            }
        )
    return {
        "version": "2.1.0",
        "$schema": (
            "https://json.schemastore.org/sarif-2.1.0.json"
        ),
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-cachedeception",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": _TOOL_URI,
                        "organization": ATTRIBUTION,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "deployment": config.name,
                    "cacheProfile": config.cache.profile,
                    "attribution": ATTRIBUTION,
                    "ruleCount": len(RULES),
                    "findingCount": len(findings),
                },
            }
        ],
    }


def render_json(findings: list[Finding], config: AnalysisConfig) -> str:
    """Render a compact machine-readable scan report."""
    payload = {
        "attribution": ATTRIBUTION,
        "deployment": config.name,
        "profile": config.cache.profile,
        "findings": [finding.to_dict() for finding in findings],
        "summary": {
            "total": len(findings),
            "by_severity": {
                name: sum(1 for item in findings if item.severity == name)
                for name in SEVERITY_ORDER
            },
        },
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_text(findings: list[Finding], config: AnalysisConfig) -> str:
    """Render a deterministic terminal report."""
    lines = [
        "baysoz-cachedeception scan report",
        ATTRIBUTION,
        f"deployment : {config.name}",
        f"profile    : {config.cache.profile}",
        f"findings   : {len(findings)}",
    ]
    for severity in reversed(SEVERITY_ORDER):
        count = sum(1 for item in findings if item.severity == severity)
        lines.append(f"  {severity:<8}: {count}")
    lines.append("-" * 72)
    for finding in findings:
        lines.append(
            f"[{finding.rule_id}] {finding.severity.upper()} "
            f"probe={finding.probe_id} route={finding.route}"
        )
        lines.append(f"  {finding.title}")
        for key, value in finding.evidence.items():
            lines.append(f"    {key}: {value}")
        lines.append(f"  fix: {finding.remediation}")
        lines.append(f"  fingerprint: {finding.fingerprint[:16]}")
    if not findings:
        lines.append("No cache-policy violations detected by the active rules.")
    return "\n".join(lines)
