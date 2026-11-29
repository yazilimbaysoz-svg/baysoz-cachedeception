# Plan

**Baysöz Labs <baysozlabs@proton.me>**

## Phase 1 — Ecosystem analysis (complete)

- Inspected 57 existing repositories and adjacent published descriptions.
- Mined `gh search repos` and `gh search issues` for security-tool trends and
  real cache-key defects.
- Reviewed 2026 primary research (arXiv:2608.04744), YesWeHack, OWASP,
  PortSwigger and Cloudflare guidance.
- Selected cache-key/deception conformance as the uncovered, high-severity
  domain. Details: `docs/MARKET_RESEARCH.md`.

## Phase 2 — Core engine (complete)

- Strict frozen dataclass model with attribution validation.
- Two canonicalization views (cache vs origin), stable SHA-256 key witnesses.
- Seven profile templates with operator overrides.
- Fifteen deterministic causal rules with stable IDs and remediations.
- Text, JSON and SARIF 2.1.0 renderers; severity-based exit codes.

## Phase 3 — Enterprise packaging (complete)

- `pyproject.toml` (Python 3.13+, `uv`, zero runtime dependencies).
- `src/baysoz_cachedeception/`, `tests/`, `tests/fixtures/`.
- `docs/MARKET_RESEARCH.md`, `docs/ARCHITECTURE.md`, `PLAN.md`,
  `SECURITY.md`, `CHANGELOG.md`, `README.md`, `LICENSE`, CI workflow,
  `.gitignore`.
- Explicit Baysöz Labs attribution in every public file and in `--help` and
  `--version`.

## Phase 4 — Quality gates (complete)

```bash
uv venv && uv pip install -e . && uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

All gates must report zero findings. Any failure is fixed in the source, never
suppressed by weakening a rule.

## Phase 5 — Supreme Grand Jury Tribunal (complete)

- Live scan of the adversarial deployment (all rules triggered).
- Live scan of the hardened deployment (zero findings).
- SARIF round-trip, evidence and fingerprint checks.
- Requirement: `VERDICT: UNANIMOUS PASS` before release.

## Phase 6 — Release (complete)

- Public repository under `yazilimbaysoz-svg`, crisp description and topics.
- Showcase result JSON written to the designated factory path only.

## Roadmap (post-1.0, not shipped)

- Additional profile templates as vendor semantics are verified.
- Optional baseline file with expiry dates for accepted risk.
- Structured diff mode between two deployment descriptions.

**Baysöz Labs <baysozlabs@proton.me>**
