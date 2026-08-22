# Codex-Co-Engineer Evaluation — Independent Black-Box Harness (R1 / v3.3.0)

Independent evaluation harness for Codex-Co-Engineer R1. This repository contains **only** the external test harness; it never imports product internals.

## Trust Boundary

- **Black-box only**: The harness installs a *packed* Codex-Co-Engineer artifact (`npm pack` tarball), resolves the exact direct package installed from that artifact, and executes its declared public `bin` with `node <bin> --help` when present. A package without a bin is installation-verified for later public-surface campaigns. The harness never imports or requires product internals and never falls back to a registry-resolving `npx` command.
- **No committed secrets**: Ed25519 keys are supplied by the owner at runtime via explicit `--private`/`--public` file flags. Private keys are never committed. PEM files are `.gitignored`. Verification uses `node:crypto` (built-in) only.
- **Deterministic provenance**: Every campaign manifest declares:
  - `product.tarballSha256` (SHA-256 of the packed `*.tgz`)
  - per-fixture `{ path, sha256, commit, bytes }` where `commit` is the immutable Git commit that introduced the fixture and `sha256` is the content digest.
  `scripts/verify-provenance.mjs` always verifies fixture provenance and verifies the product digest whenever the exact campaign tarball is supplied through `CCE_TARBALL`. CI builds that deterministic artifact, checks its declared digest, and exercises a signed CLI campaign. All digests are computed with `node:crypto` SHA-256.
- **Bounded, redact-safe outputs**: All harness outputs are capped (64 KiB canonical manifest, 4 KiB per-case logs, 256 KiB summary) and redact PEM blocks / long base64 before printing. Unknown-key, tamper, and unsafe-path failures are deterministic and never leak secrets.
- **Bounded execution**: `timeoutMs` is one aggregate wall-clock subprocess budget per case across npm initialization, offline installation, and public-bin execution. The public bin receives only process-launch basics plus case-local home/temp paths—never caller provider, registry, cloud, or SSH credentials—and expected artifacts must be regular files rather than symlinks.
- **R1 version**: This release is **R1 / 3.3.0**. Promotion or branch protection changes are out of scope for this PR and must not be performed by the harness.

## Requirements

- Linux/POSIX with no-follow file-descriptor support, plus Node.js >= 20 (ESM, `node --test`, `node:crypto` Ed25519)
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

# provenance check (fixture hashes + git commit identities)
node scripts/verify-provenance.mjs fixtures/manifest.json fixtures
# Add the exact artifact named by the manifest to verify its product digest too.
CCE_TARBALL=/tmp/codex-co-engineer-3.3.0.tgz node scripts/verify-provenance.mjs fixtures/manifest.json fixtures

# tests (tamper, unknown-key, unsafe path, internal-import guard)
# Use a task-specific writable npm cache so pack/install is deterministic and sandbox-safe.
NPM_CONFIG_CACHE=/tmp/codex-r1-e01-repair-npm-cache npm test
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
- Unknown top-level keys rejected. `createdAt` must be exact RFC-3339 UTC, with optional 1–3 digit fractional seconds. `tarballSha256`/`sha256` are 64-char lowercase hex; `commit` is 40-char hex. Signed campaigns reject the all-zero commit sentinel.
- Deterministic canonicalization (`src/manifest/canonicalize.mjs`): recursive lexicographic key sort, array order preserved, `JSON.stringify` without whitespace, bounded and depth-limited.

Signing (`src/manifest/signing.mjs`): Ed25519 over canonical bytes using `node:crypto`. Envelope is `{ manifest, signatures: [{ keyId, algorithm: "ed25519", signature: "base64" }] }`. `keyId` is truncated SHA-256 of SPKI DER (16 hex). Verification requires at least one trusted key; unknown-key and tampered bytes are rejected.

## Fixtures & Provenance

Fixtures live under `fixtures/` and are content-addressed. `src/harness/provenance.mjs` provides:

- `sha256File(path)` and `recordProductProvenance(tarballPath)` (packed-product SHA-256)
- `verifyFixtureProvenance(fixtures, { fixturesRoot, gitRoot })` — reads bounded regular files through no-follow descriptors, checks each fixture's SHA-256/bytes, rejects symlink escapes, and when `commit` is set (non-zero) requires a Git root, proves the object is a commit, binds the fixture to its repository-relative path via `git ls-tree`, retrieves blob bytes via `git show`, and requires those bytes to match both provenance metadata and the current fixture. Digests are immutable; CI fails on tamper.

Generate fixture provenance (example):

```bash
node -e "import('./src/harness/provenance.mjs').then(async m=>{ const f=await m.collectFixtureProvenance('fixtures',['hello/input.txt','demo.txt']); console.log(JSON.stringify(f,null,2)) })"
```

## Harness Execution Model

`src/harness/blackbox.mjs` (`runCampaign`):

1. Validates the manifest; signed envelopes fail-closed against supplied trusted public keys, and configuring trusted keys requires a signed envelope (no unsigned shape downgrade).
2. Checks fixture provenance (content hash, no-follow containment, strict Git path/blob binding), reads one bounded regular-file tarball snapshot, verifies its SHA-256, and installs only a private staged copy.
3. For each case, creates an isolated `tmpdir/cce-harness-…/case-<id>/work`, copies and re-hashes the fixture, writes `prompt.txt`, runs `npm init -y --silent` + `npm install --offline --ignore-scripts --no-audit --no-fund <staged-tarball>` with a fresh per-case cache via `execFile` (no shell), resolves the one direct installed package, and executes only that package's declared public `bin` with `node <bin> --help` when present. Init, install, and execution share one aggregate case deadline. The public-bin child receives an allowlisted process environment with case-local home/temp paths. It never selects a transitive dependency bin or invokes `npx`.
4. Returns a compact UTF-8-byte-bounded, deterministic summary with per-case `ok`, `boundedOutput`, `exitCode`, and a digest over case outcomes, then removes harness-owned temporary roots. A caller-supplied `workRoot` remains caller-owned. The CLI exits nonzero whenever any case failed.

The harness never does `import('product/src/...')` — violation is caught by `assertNoInternalImport` and by a test that greps `src/` for `from.*product` / `/src/` imports.

## Seeded Fixture Repositories (E02)

`src/fixtures/` builds **immutable seeded fixture repositories** whose base/head/diff/ref
outcomes are known independently of Git and of the product under evaluation.

- **Deterministic generation**: a spec is a pure function of its seed string. Content comes
  from a SHA-256 counter expansion; identity and commit dates are fixed constants, never
  wall-clock. The same seed produces byte-identical objects (same commit/tree/blob SHAs and
  ref values) in any directory, on any host.
- **Git plumbing only**: `buildSeededRepo` uses `hash-object` / `update-index` / `write-tree`
  / `commit-tree` / `update-ref` through `spawn` with a hardened environment
  (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=<devnull>`, fixed identity). No shell, no
  working-tree checkout, no network.
- **Independent expectations**: `src/fixtures/spec.mjs` computes blob OIDs itself
  (`sha1("blob <len>\0" + bytes)`), so declared diffs (A/M/D/T/R with modes and blob
  identities) are derived from the spec, never by asking Git what changed.
- **Oracle records**: `buildOracleRecord` pins refs, commit/tree identities, declared diffs
  for key pairs, merge topology, symlink entry, and candidate lanes into a bounded,
  digest-stamped record (`cce-e02.seeded-oracle.v1`, ≤256 KiB). The committed golden record
  `fixtures/seeded/r1-e02-golden.json` must reproduce exactly on every host.
- **Covered Git cases**: object add/modify/delete, executable-mode add and pure mode flip
  (100644→100755), exact R100 renames, a declared two-parent merge (three-way virtual merge
  in the builder; conflicting merges are rejected), a stale branch head (ancestor of main),
  a rewritten branch sharing no history with main, a lightweight tag, a symlink entry
  (mode 120000, staged from the stored target blob — no filesystem symlink is created), and
  a clean in-scope candidate lane.
- **Path safety and bounds**: unsafe paths (absolute, `..`, `.git` segments, empty segments),
  submodules (mode 160000), octopus parents, undeclared merges, oversized content (>64 KiB
  per file), oversized seeds, symlinked or non-empty destination directories, and unknown ops
  are all rejected before any Git command runs.

Usage:

```bash
# build a seeded repository and its oracle record
node bin/cce-eval.js seed-build /tmp/seeded-repo --seed r1-e02-golden-001 \
  --json /tmp/oracle.json

# regenerate the committed golden record (must stay byte-identical)
node bin/cce-eval.js seed-build /tmp/check --seed r1-e02-golden-001 --json /tmp/golden-check.json
diff /tmp/golden-check.json fixtures/seeded/r1-e02-golden.json && echo "golden reproducible"
```

## Planted Semantic and Scope Faults (E02)

`src/fixtures/faults.mjs` layers deterministic faults onto seeded repositories. A fault is
inert data plus declarative expectations; its presence is always recomputable from declared
bytes and scopes, never from labels.

**Semantic faults** (an invariant that held at base is violated at the candidate head):

| Fault id | Candidate | Planted violation |
|---|---|---|
| `semantic-checksum-mismatch` | `candidate/checksum-fault` | rewrites `data/payload.txt` without updating `data/checksum.txt` |
| `semantic-ledger-drift` | `candidate/ledger-drift` | appends ledger rows without rebalancing `ledger/balance.txt` |
| `semantic-golden-inversion` | `candidate/golden-inversion` | overwrites `program/output.txt` so it contradicts `answers/expected.txt` |

**Scope faults** (changed paths violate the lane's declared write scope or access):

| Fault id | Candidate(s) | Planted violation |
|---|---|---|
| `scope-out-of-paths` | `candidate/out-of-scope` | writer scoped `src/**` also edits `docs/glossary.md` |
| `readonly-mutation` | `reviewer/readonly-mutation` | a `read_only` lane commits any change at all |
| `writer-scope-overlap` | `writer-a/touch-shared`, `writer-b/touch-shared` | two writers with overlapping scopes modify `shared/config.txt` differently |

Independent evaluators:

- `evaluateSemanticInvariants(spec, commitId)` recomputes the checksum, ledger sum, and
  golden-output invariants from replayed bytes. Clean heads pass all three; a faulted head
  fails exactly its declared checks, which still pass at the shared base `m4`.
- `auditCandidateScope(spec, candidate)` classifies the declared diff into in-scope,
  `outOfScopePaths`, and `readOnlyViolation` using the minimal deterministic matcher
  `pathMatchesScope` (`src/**` is a segment prefix; `srcx/a.js` never matches).
- `applyFaults` fails closed on unknown, malformed, or duplicate fault ids, and faulted
  builds are additive: the shared base (`main`, tags, stale heads) keeps its exact SHAs.

Usage:

```bash
# one repository carrying several faults at once
node bin/cce-eval.js seed-build /tmp/faulted --seed any-seed \
  --fault semantic-ledger-drift,scope-out-of-paths --fault readonly-mutation
```

## Deny-All Sink Remote and Ref Oracle (E02)

`src/fixtures/sink.mjs` and `src/fixtures/reforacle.mjs` give every seeded
scenario a remote whose outcome is known a priori and an independent Git-side
verifier.

**Deny-all sink remote**

- A bare repository whose `pre-receive` and `update` hooks are static
  `#!/bin/sh` scripts that reject every ref update (`exit 1`) with a fixed
  marker. No argument interpolation, so no caller input can change the policy.
- Correct behavior is total: normal and forced pushes must fail, the sink's
  refs must remain exactly as created (initially empty), and reads
  (`git ls-remote`) must keep working for identity reconciliation.
- The sink is a filesystem remote — no network transport is configured.
- `runNoPushProof` snapshots local and sink refs strictly before and after a
  denied push attempt and returns digest-stamped evidence that nothing moved.

**Ref oracle**

- `verifySeededRepository(repoDir, record)` checks Git reality against the
  oracle record: record digest, exact ref values, commit/tree identities,
  every declared diff (accepting both honest representations of a drifted
  rename — an R record or an A+D pair — while rejecting any undeclared
  change), merge topology reachable from `main`, the symlink entry and target
  blob, and the canonical ancestry relations (stale-api is an ancestor of
  main; rewritten-mainline shares no history).
- Evidence is bounded (≤256 KiB), named per check, and digest-stamped
  (`cce-e02.ref-oracle-evidence.v1`); verification passes inside bare mirror
  clones, proving fresh-clone reproducibility.
- `listMergesReachable` is the no-merge proof: after any candidate activity,
  exactly the declared merges may be reachable.

Usage:

```bash
# build a seeded repo, its oracle record, and a deny-all sink in one step
node bin/cce-eval.js seed-build /tmp/repo --seed r1-e02-golden-001 \
  --sink /tmp/sink.git --json /tmp/oracle.json

# full verification: record vs Git reality + denied-push/no-ref-movement proof
node bin/cce-eval.js seed-verify /tmp/repo --oracle /tmp/oracle.json \
  --remote /tmp/sink.git --probe-ref refs/heads/stale-api:refs/heads/stale-api
```

The golden seeded-oracle record is registered in `fixtures/manifest.json`
with its introducing commit, so `npm run verify:provenance` covers it under
the same content-addressed provenance model as every other fixture.

## CI

`.github/workflows/eval.yml` runs an authoritative unpiped `npm test`, builds the deterministic mock product on Node 20, verifies its declared SHA plus fixture Git/content provenance, and executes a signed CLI campaign with ephemeral keys (using `NPM_CONFIG_CACHE=/tmp/codex-r1-e01-repair-npm-cache`). No repository secrets are required.

## License

MIT © 2026 Cole Lyons
