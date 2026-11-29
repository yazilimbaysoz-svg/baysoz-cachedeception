# Market research: cache-key conformance as an appsec red-team gate

**Baysöz Labs <baysozlabs@proton.me>**

## 1. Method

1. Inspected all 57 entries in `/home/runner/work/_temp/existing-repos.json`
   and cross-checked adjacent projects' published descriptions with
   `gh repo view`.
2. Mined live GitHub with `gh search repos` for high-star security tooling and
   `gh search issues` for cache-policy defects, then reviewed 2026 primary
   research and vendor guidance.
3. Selected a domain that is (a) operationally expensive when wrong,
   (b) not already covered by the portfolio, and (c) deterministic enough for a
   CI gate with zero services and zero local models.

## 2. Live ecosystem evidence

`gh search repos 'topic:security-tools star:>1000 pushed:>2026-01-01'`
returned, among others:

| Repository | Stars | Positioning |
| --- | --- | --- |
| KeygraphHQ/shannon | 52,420 | AI pentester that proves exploits |
| aquasecurity/trivy | 39,859 | Container/IaC/SBOM findings |
| gitleaks/gitleaks | 31,410 | Secret detection |
| trufflesecurity/trufflehog | 29,779 | Leaked credential verification |
| NVIDIA/SkillSpector | 28,073 | Agent-skill supply-chain scanning |
| google/osv-scanner | 11,654 | Dependency vulnerability scanning |

The signal is consistent: security automation is well funded at the *finding*
layer, but almost nothing in that cohort validates **cache-key semantics as a
deployable contract**. Shannon-class dynamic exploitation needs a live target
and cannot be a pre-deployment gate; Trivy/OSV scan artifacts, not edge
behavior; SkillSpector handles a different supply chain.

`gh search issues 'web cache poisoning' --state open` returned active reports
including `caido-community/scanner#173` ("Web cache poisoning"),
`sanehunters/sane_web#19` (web cache poisoning & cache deception), and
multiple bounty reports about *unkeyed headers*. `gh search issues 'cache key
normalization' --state open` returned `yegor256/factbase#2056` ("CachedQuery
ignores query params in its cache key") and `medblocks/openFHIR#179` ("cache
key normalization ... overwrite repeated values"). These are real defects:
collisions between distinct logical requests are still being found manually,
per project, after the fact.

Primary 2026 material strengthens the case:

- arXiv:2608.04744 (Aug 2026), *Web Cache Overflow: Exploiting Imprecise Keys
  for Cache Degradation and Beyond* (Akamai/Northeastern/University of
  Trento): imprecise keys allow redundant entries, eviction pressure and
  poisoning; the authors conclude precise key design is the direct mitigation.
- YesWeHack Lab (Sep 2026), *Cache key injection: Smuggling poison through the
  door*: separator-free Nginx keys collide across ACL boundaries, yielding
  cache deception, CPDoS and stored XSS.
- Cloudflare cache docs (updated May 2026): do not rely on unkeyed headers or
  GET bodies.
- OWASP Web Cache Security Cheat Sheet: base eligibility on route policy,
  reject suffix/path_info surprises, coordinate origin and intermediary
  policies, and fail closed on conflicting policy.
- PortSwigger Web Security Academy and *Gotta cache 'em all*: encoded slash,
  dot-segment and suffix normalization differentials are the core exploit
  primitive.

## 3. Portfolio gap analysis

Existing Baysöz Labs repositories already cover:

- request smuggling (`baysoz-desyncforge`) — **parser ambiguity on the wire**,
  not edge storage keys;
- URL/SSRF canonicalization (`baysoz-ssrfcanon`) — **single URL parser**, not a
  cache-vs-origin differential with TTL and Vary semantics;
- Kubernetes route shadowing (`baysoz-routegate`) — **Gateway API**, not HTTP
  shared-cache policy;
- OpenAPI drift (`baysoz-contractlattice`) and BOLA (`bolaforge`) — **API shape
  and authorization**, not intermediary caching;
- agent/MCP contracts (`baysoz-skillbound`, `baysoz-mcpcontract`) — **tool
  trust**, unrelated to CDN configuration;
- provenance and JOSE (`baysoz-provenancegate`, `baysoz-josegate`) —
  **artifact and token trust**, not cacheability.

No existing repository models cache-key construction, `Vary`, TTL budgets,
static-suffix classification, method overrides, forwarded headers, or
cache/origin normalization differentials. `baysoz-cachedeception` fills a
distinct, high-severity trust boundary.

## 4. Why a deterministic offline oracle is the right product

- **Pre-deployment**: a wrong CDN rule can expose a victim's cached profile in
  production; scanning after deploy is too late.
- **Reproducible**: every finding carries the exact key string, SHA-256 of the
  key, canonical paths, flags and probe identity. No probabilistic detector,
  no LLM, no network.
- **CI-native**: SARIF 2.1.0 + severity thresholds (`--fail-on`) let teams gate
  pull requests that change cache policy.
- **Bounded scope**: fifteen rules cover the documented 2024-2026 cache
  deception/poisoning corpus; the model does not claim runtime exploit
  verification, and the README says so explicitly.

## 5. Selection decision

Build a **Python 3.13+ standard-library-only CLI/library**, installed with
`uv`, named `baysoz-cachedeception`. It combines a validated deployment model,
two canonicalization engines (edge vs origin), a fifteen-rule causal engine, a
live adversarial fixture, and a tribunal that refuses release unless every
rule is exercised, every witness is well-formed, and the hardened deployment
is clean.

Attribution for all artifacts: **Baysöz Labs <baysozlabs@proton.me>**.
