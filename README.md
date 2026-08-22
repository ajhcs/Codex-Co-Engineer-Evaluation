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

## Mock Provider Fleet (E03)

`src/fleet/` models provider transport behavior deterministically as an
independent oracle, without importing product code. Three transport families
cover the R1 provider surface:

| Transport | Analogue | Same-session reply | Uncertain dispatch | Identity model |
|---|---|---|---|---|
| `persistent` | Grok / Cursor Local | exactly one reply round per lane, session survives reconnect | preserved, never replayed | session id from dispatch |
| `one-shot` | DSH Muse / Ox Alpha | unsupported (`reply_unsupported`); questions become unresolved evidence | preserved, never replayed | single dispatch ledger |
| `cloud` | Cursor Cloud | unsupported; questions become unresolved evidence | preserved, never replayed | request id, agent run id, branch, base/head SHA |

Shared contract enforced by every transport:

- **Intent before send.** `dispatch_intent` is journaled before the send may
  happen. A disconnect after intent yields an *uncertain* dispatch outcome;
  any further dispatch for that assignment is rejected (`replay_rejected`).
  Failures that occur strictly before a send (link down, cloud base SHA not
  visible) leave the lane safely retryable.
- **No post-dispatch fallback.** Once `hasPossibleDispatch()` is true, callers
  must refuse provider fallback; transports keep the evidence needed to prove
  the refusal.
- **Same-session attention.** Persistent lanes answer at most one execution
  reply round; a second new question becomes `unresolved_attention`. One-shot
  and cloud lanes never accept replies; their questions remain unresolved
  evidence instead of fabricated continuations.
- **Cancellation evidence.** Cancellation before dispatch confirms trivially.
  After dispatch, confirmation may be lost or impossible (uncertain dispatch,
  link down, injected loss): the lane records `cancel_unconfirmed` and keeps
  the evidence rather than pretending the child ended.
- **Late terminals and duplicates.** Terminal events that arrive after the
  lane settled are recorded as late evidence and never overwrite the verified
  outcome. Cloud delivery callbacks de-duplicate by callback id (first wins,
  duplicates counted).
- **Cloud identity reconciliation.** The cloud transport requires a pushed
  base SHA at preflight (`base_sha_not_visible` otherwise) and reconciles
  request id / agent run id / branch / head SHA against its expectation;
  drift surfaces as named discrepancies (`reconcile_failed`) instead of being
  silently accepted.
- **Content-free bounded evidence.** The journal accepts only lifecycle
  fields: identifiers, counters, states, byte counts. Content-bearing field
  names (`prompt`, `response`, …), oversized strings, and secret-shaped
  strings are rejected or redacted at the record boundary. Journals are
  bounded (4096 events) and fail closed at the bound.

All identifiers are derived from canonical SHA-256 over bounded inputs — no
randomness — so identical operation sequences produce byte-identical journals
and digests on every run.

### Virtual clock, disconnect controls, and scenarios

`src/fleet/clock.mjs` provides `VirtualClock`: a bounded, monotonic,
integer-millisecond clock. No fleet module reads wall-clock time or schedules
real timers, so deadline expiry, silence windows, and late-event ordering are
bit-reproducible.

`src/fleet/scenario.mjs` executes strict JSON scenarios on that clock:

- **Assignments (1–8).** Each declares one transport, a virtual deadline
  (1..600000 ms), and, for cloud, the branch/base-SHA/pushed spec.
- **Steps (≤256).** Ordered by `(at, index)` on the virtual clock:
  `dispatch` (with `severAfterIntent` uncertainty), `progress`, `attention`,
  `reply`, `terminal`, `callback`, `mutate` (identity drift), `reconcile`,
  `cancel` (with `loseConfirmation`), `disconnect` / `reconnect`
  (deterministic disconnect controls targeting one or `*` assignments),
  `restart` (snapshot/restore of every lane), and `fallback`
  (rejected after any possible dispatch).
- **Deadline and silence oracle.** A dispatched, unsettled, non-cancelled,
  certain lane whose deadline passes is marked `timedOut` on the virtual
  clock; with zero provider events since dispatch it is additionally marked
  `silentTimeout`. Terminals arriving after settle are late evidence.
- **Wake-reason oracle.** Attention, terminal, cancellation, reconcile, and
  deadline events are actionable wakes; routine progress is suppressed, so
  receipts prove routine text never wakes the aggregate wait.
- **Bounded content-free receipts.** Receipts carry identifiers, states,
  counters, wake reasons, and journal digests — never prompts, responses, or
  credentials — serialized as canonical JSON under the 64 KiB bound. The
  receipt includes fault-containment counters (replays rejected, duplicate
  callbacks suppressed, late terminals recorded, cancel losses, restarts
  survived, unsupported replies rejected).

CLI:

```bash
node bin/cce-eval.js fleet-run fixtures/scenarios/persistent-normal.json
# byte-identical output on every run; --out <path> writes the receipt instead
```

Provenance split (E01 rules preserved): scenario *inputs* are committed data
bound by `fixtures/manifest.json` entries (SHA-256 + introducing commit,
verified by `scripts/verify-provenance.mjs`); generated golden *receipts* are
content-bound by `fixtures/goldens/index.json` and proven reproducible by the
two-run regeneration tests.

`scripts/generate-fleet-goldens.mjs` regenerates `fixtures/goldens/` and
refuses to write unless two consecutive runs of every scenario are
byte-identical — deterministic two-run evidence is a generation precondition.
`fixtures/goldens/index.json` records each receipt's SHA-256 and byte size.

## CI

`.github/workflows/eval.yml` runs an authoritative unpiped `npm test`, builds the deterministic mock product on Node 20, verifies its declared SHA plus fixture Git/content provenance, and executes a signed CLI campaign with ephemeral keys (using `NPM_CONFIG_CACHE=/tmp/codex-r1-e01-repair-npm-cache`). No repository secrets are required.

## License

MIT © 2026 Cole Lyons
