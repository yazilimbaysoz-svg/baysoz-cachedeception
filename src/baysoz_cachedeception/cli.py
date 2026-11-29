"""Command-line interface for the cache oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import ATTRIBUTION, __version__
from .engine import analyze_config
from .models import AnalysisConfig, ConfigError, load_config
from .profiles import profile_names
from .rules import RULES, SEVERITY_ORDER, Finding
from .sarif import render_json, render_text, to_sarif
from .tribunal import render_tribunal, run_tribunal, tribunal_json

_DESCRIPTION = (
    "Offline cache-key conformance and web-cache deception oracle. "
    "Models cache and origin trust boundaries from a JSON deployment "
    "description and emits deterministic, evidence-backed SARIF."
)
_EPILOG = (
    f"{ATTRIBUTION}\n"
    "Docs: https://github.com/yazilimbaysoz-svg/baysoz-cachedeception"
)


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI parser with enterprise metadata."""
    parser = argparse.ArgumentParser(
        prog="baysoz-cachedeception",
        description=_DESCRIPTION,
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"baysoz-cachedeception {__version__} — {ATTRIBUTION}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan",
        help="Analyze a deployment JSON file",
        description=_DESCRIPTION,
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument("config", help="path to deployment JSON")
    scan.add_argument(
        "--format",
        choices=("text", "sarif", "json"),
        default="text",
        help="report format (default: text)",
    )
    scan.add_argument("--output", help="write report to a file instead of stdout")
    scan.add_argument(
        "--fail-on",
        choices=(*SEVERITY_ORDER, "none"),
        default="high",
        help="exit 1 at or above this severity (default: high)",
    )

    subparsers.add_parser(
        "profiles",
        help="List bundled cache profile templates",
        description="List bundled, operator-verifiable cache profile templates.",
        epilog=_EPILOG,
    )
    subparsers.add_parser(
        "rules",
        help="List deterministic rule catalog",
        description="List the rule catalog with default severities.",
        epilog=_EPILOG,
    )

    tribunal = subparsers.add_parser(
        "tribunal",
        help="Run the live Supreme Grand Jury Tribunal",
        description=(
            "Execute the engine against adversarial and hardened deployments, "
            "then require unanimous verdicts."
        ),
        epilog=_EPILOG,
    )
    tribunal.add_argument(
        "--format", choices=("text", "json"), default="text", help="transcript format"
    )
    return parser


def _render_scan(
    findings: list[Finding], config: AnalysisConfig, report_format: str
) -> str:
    if report_format == "sarif":
        return json.dumps(to_sarif(findings, config), indent=2, ensure_ascii=False)
    if report_format == "json":
        return render_json(findings, config)
    return render_text(findings, config)


def _emit(report: str, output: str | None) -> None:
    if output:
        Path(output).write_text(f"{report}\n", encoding="utf-8")
    else:
        print(report)


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            config = load_config(args.config)
            findings = analyze_config(config)
            report = _render_scan(findings, config, args.format)
            _emit(report, args.output)
            if args.fail_on == "none":
                return 0
            threshold = SEVERITY_ORDER[args.fail_on]
            if any(
                SEVERITY_ORDER[item.severity] >= threshold for item in findings
            ):
                return 1
            return 0
        if args.command == "profiles":
            print(f"Cache profile templates — {ATTRIBUTION}")
            for name in profile_names():
                print(f"  {name}")
            return 0
        if args.command == "rules":
            print(f"Rule catalog — {ATTRIBUTION}")
            for spec in RULES.values():
                print(f"  {spec.id} [{spec.severity}] {spec.name}: {spec.summary}")
            return 0
        if args.command == "tribunal":
            verdicts, findings = run_tribunal()
            transcript = (
                tribunal_json(verdicts, findings)
                if args.format == "json"
                else render_tribunal(verdicts, findings)
            )
            print(transcript)
            return 0 if all(verdict.passed for verdict in verdicts) else 1
    except (ConfigError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


__all__ = ["build_parser", "main"]
