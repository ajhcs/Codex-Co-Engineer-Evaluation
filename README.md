# Codex-Co-Engineer Evaluation — Independent Black-Box Harness (R1 / v3.3.0)

Independent evaluation harness for Codex-Co-Engineer R1. This repository contains **only** the external test harness; it never imports product internals.

## Trust Boundary

- **Black-box only**: The harness installs and executes a *packed* Codex-Co-Engineer artifact (`npm pack` tarball) exclusively through public entrypoints (`npm install <tgz>` + `npx <bin>` / `node <bin --help>`). No `import`/`require` of product `src/` or internal modules. Grep-enforced: `src/harness/blackbox.mjs` uses `execFile('npm' …)` and `execFile('node', [binPath,…])` only.
- **No committed secrets**: Ed25519 keys are supplied by the owner at runtime via `--private`/`--public` flags or `CCE_*` env vars. Private keys are never committed. PEM files are `.gitignored`. Verification uses `node:crypto` (built-in) only.
- **Deterministic provenance**: Every campaign manifest declares:
  - `product.tarballSha256` (SHA-256 of the packed `*.tgz`)
  - per-fixture `{ path, sha256, commit, bytes }` where `commit` is the immutable Git commit that introduced the fixture and `sha256` is the content digest.
  `scripts/verify-provenance.mjs` verifies both at CI time. All digests are computed with `node:crypto` SHA-256.
- **Bounded, redact-safe outputs**: All harness outputs are capped (64 KiB canonical manifest, 4 KiB per-case logs, 256 KiB summary) and redact PEM blocks / long base64 before printing. Unknown-key, tamper, and unsafe-path failures are deterministic and never leak secrets.
- **R1 version**: This release is **R1 / 3.3.0**. Promotion or branch protection changes are out of scope for this PR and must not be performed by the harness.

## Requirements

- Node.js >= 20 (ESM, `node --test`, `node:crypto` Ed25519)
- No third-party runtime dependencies

## Quick Start

```bash
# validate a manifest
node bin/cce-eval.js validate fixtures/manifest.json

# canonicalize (deterministic JSON, sorted keys, no whitespace)
node bin/cce-eval.js canonicalize fixtures/manifest.json

# generate owner keys (do not commit the private key)
node bin/cce-eval.js keygen --private /tmp/cce-private.pem --public /tmp/cce-public.pem

# sign a manifest (produces envelope with Ed25519 signature over canonical bytes)
node bin/cce-eval.js sign fixtures/manifest.json --private /tmp/cce-private.pem --out fixtures/manifest.signed.json

# verify a signed envelope (unknown-key rejection, tamper detection)
node bin/cce-eval.js verify fixtures/manifest.signed.json --public /tmp/cce-public.pem

# run a campaign black-box against a packed product tarball
CCE_TARBALL=/tmp/codex-co-engineer-3.3.0.tgz \
node bin/cce-eval.js run fixtures/manifest.signed.json \
  --tarball /tmp/codex-co-engineer-3.3.0.tgz \
  --fixtures ./fixtures \
  --public /tmp/cce-public.pem

# provenance check (fixture hashes + git commit identities + product sha)
node scripts/verify-provenance.mjs fixtures/manifest.json fixtures
CCE_TARBALL=/tmp/codex-co-engineer-3.3.0.tgz node scripts/verify-provenance.mjs fixtures/manifest.json fixtures

# tests (tamper, unknown-key, unsafe path, internal-import guard)
npm test
```

## Campaign Manifest Schema

Strict, bounded, deterministic:

```json
{
  "schemaVersion": "1.0.0",
  "campaignId": "r1-example-01",
  "createdAt": "2026-08-21T00:00:00.000Z",
  "harnessVersion": "3.3.0",
  "product": { "tarballSha256": "<64 hex>" },
  "fixtures": [{ "path": "hello/input.txt", "sha256": "<64 hex>", "commit": "<40 hex>", "bytes": 22 }],
  "cases": [{ "id": "case-1", "fixture": "hello/input.txt", "prompt": "summarize the fixture" }],
  "limits": { "maxCases": 64, "maxBytes": 4194304, "timeoutMs": 600000 }
}
```

Rules enforced in `src/manifest/schema.mjs`:

- `campaignId` / case `id` match `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`, bounded lengths.
- All paths are safe relative paths: no absolute, no `..`, no empty segments, ≤256 chars, ≤64 cases, ≤64 fixtures, prompts ≤4096 chars, total canonical bytes ≤64 KiB.
- Unknown top-level keys rejected. `createdAt` must be ISO-8601 UTC. `tarballSha256`/`sha256` are 64-char lowercase hex; `commit` is 40-char hex.
- Deterministic canonicalization (`src/manifest/canonicalize.mjs`): recursive lexicographic key sort, array order preserved, `JSON.stringify` without whitespace, bounded and depth-limited.

Signing (`src/manifest/signing.mjs`): Ed25519 over canonical bytes using `node:crypto`. Envelope is `{ manifest, signatures: [{ keyId, algorithm: "ed25519", signature: "base64" }] }`. `keyId` is truncated SHA-256 of SPKI DER (16 hex). Verification requires at least one trusted key; unknown-key and tampered bytes are rejected.

## Fixtures & Provenance

Fixtures live under `fixtures/` and are content-addressed. `src/harness/provenance.mjs` provides:

- `sha256File(path)` and `recordProductProvenance(tarballPath)` (packed-product SHA-256)
- `verifyFixtureProvenance(fixtures, { fixturesRoot, gitRoot })` — checks each fixture's SHA-256 and that `commit` exists via `git cat-file -t`, with `bytes` size check. Digests are immutable; CI fails on tamper.

Generate fixture provenance (example):

```bash
node -e "import('./src/harness/provenance.mjs').then(async m=>{ const f=await m.collectFixtureProvenance('fixtures',['hello/input.txt','demo.txt']); console.log(JSON.stringify(f,null,2)) })"
```

## Harness Execution Model

`src/harness/blackbox.mjs` (`runCampaign`):

1. Validates manifest, verifies signatures (if envelope), checks fixture provenance and product SHA-256.
2. For each case, creates an isolated `tmpdir/cce-harness-…/case-<id>/work`, copies the fixture (size-capped), writes `prompt.txt`, runs `npm init -y --silent` + `npm install --silent <tarball>` via `execFile` (no shell), discovers the product's public `bin` from `node_modules/*/package.json`, executes `node <bin> --help` or `npx --yes <bin> --help` (public entry only), bounds and redacts output, checks `expectedArtifacts`.
3. Returns a bounded, deterministic summary with per-case `ok`, `boundedOutput`, `exitCode`, and a digest over case outcomes.

The harness never does `import('product/src/...')` — violation is caught by `assertNoInternalImport` and by a test that greps `src/` for `from.*product` / `/src/` imports.

## CI

`.github/workflows/eval.yml` runs `npm test` and `node scripts/verify-provenance.mjs` on Node 20. No secrets are required; keys are ephemeral in CI (or supplied via repository secrets at evaluation time).

## License

MIT © 2026 Cole Lyons
