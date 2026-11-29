"""Engine tests — Baysöz Labs <baysozlabs@proton.me>."""

import json
from pathlib import Path

import pytest

from baysoz_cachedeception.engine import analyze_config, match_route
from baysoz_cachedeception.models import AnalysisConfig, ConfigError, load_config
from baysoz_cachedeception.profiles import build_profile
from baysoz_cachedeception.rules import RULES
from baysoz_cachedeception.tribunal import hardened_config, unsafe_config

FIXTURES = Path(__file__).parent / "fixtures"


def test_fixture_scan_triggers_every_rule() -> None:
    config = load_config(FIXTURES / "adversarial-deployment.json")
    findings = analyze_config(config)
    assert {finding.rule_id for finding in findings} == set(RULES)
    assert findings == sorted(
        findings, key=lambda item: (item.rule_id, item.probe_id)
    )


def test_hardened_fixture_has_zero_findings() -> None:
    config = load_config(FIXTURES / "hardened-deployment.json")
    assert analyze_config(config) == []


def test_tribunal_configs_are_faithful_to_fixtures() -> None:
    unsafe = load_config(FIXTURES / "adversarial-deployment.json")
    assert analyze_config(unsafe) == analyze_config(unsafe_config())
    assert analyze_config(hardened_config()) == []


def test_longest_prefix_route_wins() -> None:
    config = unsafe_config()
    route, _ = match_route(
        "/account/profile/avatar.png", config.routes, config.origin_normalization
    )
    assert route is not None
    assert route.name == "account"


def test_bypass_paths_suppress_cacheability() -> None:
    config = unsafe_config()
    cache = build_profile(
        "cloudflare",
        bypass_paths=["/account"],
        default_ttl_seconds=600,
        honor_no_store=False,
        store_set_cookie=True,
    )
    object.__setattr__(config, "cache", cache)
    assert not any(
        finding.rule_id == "CACHE-001" and finding.probe_id == "P01"
        for finding in analyze_config(config)
    )


def test_fingerprint_is_stable_and_unique_per_finding() -> None:
    first = analyze_config(unsafe_config())
    second = analyze_config(unsafe_config())
    assert [item.fingerprint for item in first] == [
        item.fingerprint for item in second
    ]
    assert len({item.fingerprint for item in first}) == len(first)


def test_invalid_attribution_is_rejected() -> None:
    raw = json.loads((FIXTURES / "adversarial-deployment.json").read_text())
    raw["attribution"] = "Unattributed"
    with pytest.raises(ConfigError):
        AnalysisConfig.from_dict(raw)
