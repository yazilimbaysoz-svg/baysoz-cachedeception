# Architecture

**Baysöz Labs <baysozlabs@proton.me>**

## 1. System shape

Single-process Python 3.13+ CLI/library. Standard library only. No network
calls, no subprocesses, no services, no models, no mutable global state.

```text
tests/fixtures/*.json  or  deployment.json
            |
            v
  models.AnalysisConfig.from_dict      (strict validation, frozen dataclasses)
            |
            +--> canonical.normalize_path       (cache view)
            |         canonical.canonical_query
            |         canonical.cache_key       (SHA-256 witness)
            |
            +--> engine.match_route             (origin view)
            |
            v
  engine.analyze_config  -> rules.RULES (15 checks)
            |
            v
  rules.Finding[fingerprint, evidence, remediation]
            |
            +--> sarif.render_text / render_json / to_sarif
            |
            v
  cli.main (exit 0/1/2)  +  tribunal.run_tribunal (unanimity gate)
```

## 2. Modules

| Module | Responsibility |
| --- | --- |
| `models.py` | Validated, immutable deployment model; rejects unknown normalization options, invalid key parts, duplicate IDs and wrong attribution |
| `canonical.py` | Reference path/query/header canonicalization under explicit policies; cache-key derivation and stable digests |
| `profiles.py` | Operator-verifiable profile templates (Cloudflare, Fastly, Nginx, Varnish, Akamai, Azure Front Door, Squid) |
| `rules.py` | Static rule catalog with severity, remediation and tags; finding model with stable fingerprint |
| `engine.py` | Route resolution, cacheability, TTL resolution, 15 causal checks |
| `sarif.py` | Deterministic text/JSON/SARIF 2.1.0 renderers |
| `tribunal.py` | Live adversarial and hardened deployments; three independent justices |
| `cli.py` | `scan`, `profiles`, `rules`, `tribunal`; attribution in `--help`/`--version` |

## 3. Trust boundaries modeled

1. **Cache boundary** — how the edge decodes percent escapes, resolves dot
   segments, treats semicolons, deduplicates/ignores query parameters, joins
   key components, applies `Vary`, stores credentials, caches errors and
   honors `no-store`.
2. **Origin boundary** — how the application resolves the *same* bytes to a
   route, which sensitivity/auth class that route has, and which request
   components actually influence its response.

A finding is emitted only when the declared model shows that distinct logical
requests can map to one cache key or that a sensitive response can be stored.
No finding is inferred from strings alone.

## 4. Rules as causal checks

- **Key collisions**: CACHE-002, -005, -006, -010, -011, -013 — inputs that
  change the origin response but are absent from the key/Vary or are merged
  ambiguously.
- **Deception**: CACHE-001, -003, -004, -012 — cache and origin disagree about
  normalization, suffix classification or sensitivity.
- **Response policy**: CACHE-007, -008, -009, -014, -015 — stored headers,
  missing Vary, TTL beyond budget, ignored `no-store`, cached errors.

Each rule is a pure predicate over `(probe, cache_key, route, config)`; rule
IDs are stable so CI baselines can rely on them.

## 5. Determinism and evidence

- Sorting is by `(rule_id, probe_id)`; query pairs are sorted; headers are
  lowercased and whitespace-collapsed; key joins are explicit.
- Every finding contains the raw key, its SHA-256, canonical cache path,
  canonical origin path, flags, route, TTL and probe headers.
- Fingerprints are SHA-256 over rule/probe/route/sorted evidence. Re-running a
  scan on the same input yields byte-identical reports.
- Profile templates are starting hypotheses, not vendor truth; the model
  applies operator overrides verbatim.

## 6. Tribunal

The tribunal is in-process but uses the real `AnalysisConfig`, `analyze_config`
and `to_sarif` code paths:

1. **Coverage Justice** — all 15 rules must trigger on the adversarial
   deployment (prevents dead checks).
2. **Evidence Justice** — SARIF result count must match finding count; every
   witness, remediation and fingerprint must be well-formed (prevents
   hallucinated/stub findings).
3. **Remediation Justice** — the hardened deployment must produce zero
   findings and the unsafe rerun must be fingerprint-stable (prevents
   always-on findings).

Release requires `VERDICT: UNANIMOUS PASS`.

## 7. Non-goals

No live HTTP requests, no vulnerability exploitation, no vendor-default
authority, no probabilistic scoring, no secret handling, no telemetry. The
tool proves policy-level exposure; operators must verify against staging and
purge any test entries they create.

**Baysöz Labs <baysozlabs@proton.me>**
