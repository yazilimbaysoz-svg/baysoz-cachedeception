# baysoz-cachedeception

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-cachedeception/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-cachedeception/actions/workflows/ci.yml)
![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)

**Offline cache-key conformance and web-cache deception oracle with bounded
witnesses and SARIF CI gates — Baysöz Labs <baysozlabs@proton.me>**

`baysoz-cachedeception` reconstructs the cache key that an edge layer would
compute, resolves the same request at the origin, and reports the *exact*
request components where the two trust boundaries disagree. It is designed for
appsec red teams and platform engineers auditing CDN/reverse-proxy policy
before deployment. It performs no network I/O, runs no services, loads no
models, and needs only the Python standard library.

## Why this exists

2026 research (arXiv:2608.04744, *Web Cache Overflow*) demonstrates that
imprecise cache keys are exploitable for cache degradation and poisoning; the
OWASP Web Cache Security Cheat Sheet and PortSwigger research document the
normalization differentials behind web cache deception. Existing scanners
probe a running target heuristically; this tool makes the *policy itself*
falsifiable in CI, before traffic is exposed. See
[docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md) for the full justification.

## Install

```bash
uv venv
uv pip install -e .
uv pip install pytest
baysoz-cachedeception --version
```

Requires Python 3.13+ and `uv`. Zero runtime dependencies.

## Architecture

```text
deployment JSON (cache policy + origin routes + adversarial probes)
        |
        v
validated model  ->  canonicalization (cache view vs origin view)
        |                         |
        |                         v
        |                  cache key (SHA-256 witness)
        v                         v
   15 deterministic rules  <-  route resolution
        |
        v
 findings + bounded evidence -> text / JSON / SARIF 2.1.0 -> CI gate
        |
        v
 Supreme Grand Jury Tribunal (coverage, evidence, remediation justices)
```

Detailed module and threat-model notes: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Real CLI output

```console
$ baysoz-cachedeception --version
baysoz-cachedeception 1.0.0 — Baysöz Labs <baysozlabs@proton.me>

$ baysoz-cachedeception scan tests/fixtures/adversarial-deployment.json --fail-on none
baysoz-cachedeception scan report
Baysöz Labs <baysozlabs@proton.me>
deployment : tribunal-unsafe
profile    : cloudflare
findings   : 32
  critical: 2
  high    : 24
  medium  : 6
  low     : 0
------------------------------------------------------------------------
[CACHE-001] HIGH probe=P01 route=account
  A private or internal origin response can enter a shared cache.
    cache_key: https|/account/profile/avatar.png|
    cache_key_sha256: c44ab00744038e67bf4f55a9c158ce2dd2a3d048f9c34d3ce819950412164106
    cache_profile: cloudflare
    canonical_cache_path: /account/profile/avatar.png
    canonical_origin_path: /account/profile/avatar.png
    route: account
    sensitivity: private
    ttl_seconds: 600
  fix: Bypass the cache for authenticated routes and emit Cache-Control: private, no-store at the origin and edge.
```

The hardened fixture produces zero findings:

```console
$ baysoz-cachedeception scan tests/fixtures/hardened-deployment.json
baysoz-cachedeception scan report
Baysöz Labs <baysozlabs@proton.me>
deployment : hardened-deployment
profile    : azure-front-door
findings   : 0
  critical: 0
  high    : 0
  medium  : 0
  low     : 0
------------------------------------------------------------------------
No cache-policy violations detected by the active rules.
```

The Supreme Grand Jury Tribunal executes the engine against both deployments:

```console
$ baysoz-cachedeception tribunal
Supreme Grand Jury Tribunal — baysoz-cachedeception
Baysöz Labs <baysozlabs@proton.me>
live findings examined: 32
Coverage Justice: PASS — 15/15 rules triggered on live adversarial input
Evidence Justice: PASS — 32 SARIF results match 32 findings; all witnesses and fingerprints well-formed
Remediation Justice: PASS — hardened deployment: 0 findings; unsafe rerun deterministic
VERDICT: UNANIMOUS PASS
```

## Usage

```bash
baysoz-cachedeception scan deployment.json                 # text, exit 1 on high+
baysoz-cachedeception scan deployment.json --format sarif -o results.sarif
baysoz-cachedeception scan deployment.json --format json --fail-on none
baysoz-cachedeception profiles
baysoz-cachedeception rules
baysoz-cachedeception tribunal --format json
```

`scan` exits `0` when no finding meets `--fail-on`, `1` when one does, and `2`
for invalid input. Attribution is mandatory in the input as
`{"attribution": "Baysöz Labs <baysozlabs@proton.me>"}`.

## Rule catalog

| ID | Severity | Check |
| --- | --- | --- |
| CACHE-001 | high | Sensitive response is cacheable |
| CACHE-002 | high | Credential headers outside key/Vary |
| CACHE-003 | critical | Cache and origin resolve different routes |
| CACHE-004 | high | Static suffix over private handler |
| CACHE-005 | high | Unkeyed forwarded/rewrite header |
| CACHE-006 | high | Dropped-but-semantic query parameter |
| CACHE-007 | high | Set-Cookie stored in shared cache |
| CACHE-008 | medium | Missing Accept-Encoding Vary |
| CACHE-009 | high | TTL exceeds route budget |
| CACHE-010 | medium | Unkeyed Host variance |
| CACHE-011 | medium | Ambiguous duplicate parameter |
| CACHE-012 | critical | Dot-segment authorization bypass |
| CACHE-013 | high | Unkeyed method override |
| CACHE-014 | high | `no-store` ignored |
| CACHE-015 | medium | Cacheable error response (CPDoS) |

## CI integration

```yaml
- run: baysoz-cachedeception scan deployment.json --format sarif --output cache.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: cache.sarif
```

Profile templates are *audit starting points*, not authoritative vendor
defaults. Validate every modeled field against the live deployment; overrides
always win. This tool never contacts a target and cannot prove exploitability
on its own — it proves that the declared policy permits a specific collision
and prints the key that would be used.

## Project documents

[PLAN.md](PLAN.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) ·
[MIT LICENSE](LICENSE)

Maintained by **Baysöz Labs <baysozlabs@proton.me>**. No legal entity suffix is
used in this project's attribution.
