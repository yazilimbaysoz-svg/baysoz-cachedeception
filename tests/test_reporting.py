"""Reporting tests — Baysöz Labs <baysozlabs@proton.me>."""

import json

from baysoz_cachedeception import ATTRIBUTION
from baysoz_cachedeception.engine import analyze_config
from baysoz_cachedeception.models import load_config
from baysoz_cachedeception.rules import RULES
from baysoz_cachedeception.sarif import render_json, render_text, to_sarif
from baysoz_cachedeception.tribunal import unsafe_config

FIXTURE = "tests/fixtures/adversarial-deployment.json"


def test_sarif_shape_and_metadata() -> None:
    config = load_config(FIXTURE)
    findings = analyze_config(config)
    report = to_sarif(findings, config)
    assert report["version"] == "2.1.0"
    run = report["runs"][0]
    assert run["properties"]["attribution"] == ATTRIBUTION
    assert len(run["tool"]["driver"]["rules"]) == len(RULES)
    assert len(run["results"]) == len(findings)
    assert run["results"][0]["partialFingerprints"]


def test_json_report_is_parseable_and_attributed() -> None:
    config = unsafe_config()
    report = json.loads(render_json(analyze_config(config), config))
    assert report["attribution"] == ATTRIBUTION
    assert report["summary"]["total"] > 0
    assert report["findings"][0]["evidence"]["cache_key_sha256"]


def test_text_report_contains_attribution_and_witness() -> None:
    config = unsafe_config()
    text = render_text(analyze_config(config), config)
    assert ATTRIBUTION in text
    assert "CACHE-001" in text
    assert "cache_key_sha256" in text
