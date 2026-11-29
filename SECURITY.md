# Security policy

**Baysöz Labs <baysozlabs@proton.me>**

## Scope

`baysoz-cachedeception` is an offline analysis tool. It reads a JSON
deployment description and writes reports. It makes no network connections,
starts no services, loads no models and does not execute target-supplied code.

## Threat model

- **Input trust**: deployment JSON is untrusted structure. It is parsed with
  strict validation; unknown normalization keys, wrong types, unsupported key
  parts, duplicate IDs and missing attribution are rejected with exit code 2.
- **Output trust**: reports contain no credentials. Probe headers in fixtures
  use observational placeholder values only. Findings are bounded witnesses,
  not exploit instructions.
- **Supply chain**: zero runtime dependencies; build uses setuptools; CI pins
  no remote services beyond the package index and GitHub Actions.
- **CI integrity**: SARIF output is deterministic and fingerprinted so a
  changed policy is visible in review.

## Reporting vulnerabilities

Email **baysozlabs@proton.me** with:

1. affected version (`baysoz-cachedeception --version`),
2. minimal deployment JSON that reproduces the issue,
3. observed vs expected finding set,
4. impact assessment.

Do not open a public issue for an unpatched security defect. Baysöz Labs will
acknowledge reports and coordinate disclosure with the reporter.

## Safe-use guidance

- Use synthetic routes and observational probe values only.
- Validate profile templates against your own staging deployment before
  trusting a PASS result.
- A PASS means the *declared* policy has no modeled collision; it is not
  proof that the live deployment matches the declaration.
- If you test a live cache, use a unique namespace and purge it immediately.

## Supported versions

Security fixes are applied to the latest 1.x release.

**Baysöz Labs <baysozlabs@proton.me>**
