/**
 * Canonical E02 seeded-repository catalog.
 *
 * `canonicalRepoSpec({ seed })` returns the declarative spec for the
 * canonical seeded fixture repository. Every Git case that the R1 verifier
 * must be tested against is present exactly once and is independently
 * derivable from the seed:
 *
 *   - blob objects added / modified / deleted          (r1)
 *   - executable mode add and pure mode flip           (r2)
 *   - exact rename (R100) and rename with no edit      (r3)
 *   - a declared two-parent merge commit               (m4 via feature/stream)
 *   - stale branch head (ancestor of main tip)         (refs/heads/stale-api)
 *   - rewritten history sharing no ancestor            (rewritten-mainline)
 *   - lightweight tag ref                              (refs/tags/v1)
 *   - symlink entry (mode 120000)                      (links/current)
 *   - clean in-scope candidate lane                    (cand/clean)
 *
 * Content invariants (checksum, ledger sum, golden output) are planted clean;
 * fault variants are layered on top by src/fixtures/faults.mjs.
 */

import { createHash } from 'node:crypto';
import {
  SEED_BOUNDS,
  seededText,
  seedHex,
  validateSpec,
} from './spec.mjs';
import { applyFaults, resolveFaults } from './faults.mjs';

const CHECKSUM_PATH = 'data/checksum.txt';
const PAYLOAD_PATH = 'data/payload.txt';
const LEDGER_ROWS = 'ledger/rows.tsv';
const LEDGER_BALANCE = 'ledger/balance.txt';
const ANSWERS_EXPECTED = 'answers/expected.txt';
const PROGRAM_OUTPUT = 'program/output.txt';
const SYMLINK_PATH = 'links/current';
const SYMLINK_TARGET = '../src/app.js';

function payloadContent(seed) {
  return seededText(seed, 'payload', 12);
}

function checksumContent(seed) {
  return `${createHash('sha256').update(payloadContent(seed), 'utf8').digest('hex')}\n`;
}

function ledgerRows(seed) {
  const rows = [];
  let sum = 0;
  for (let i = 0; i < 6; i += 1) {
    // Deterministic small positive amounts keep sums stable and human-readable.
    const amount = (parseInt(seedHex(seed, `ledger/${i}`, 2), 16) % 900) + 100;
    rows.push(`row-${String(i).padStart(2, '0')}\t${amount}`);
    sum += amount;
  }
  return { text: `${rows.join('\n')}\n`, sum };
}

function answersExpected(seed) {
  return `expected-output: alpha-${seedHex(seed, 'answers', 8)}\n`;
}

function programOutputFor(expectedText) {
  const value = expectedText.replace(/^expected-output:\s*/, '').trimEnd();
  return `${value}\n`;
}

/**
 * Build the canonical spec. `faults` (used from commit 2 onward) appends
 * additional candidate branches; each entry is resolved by faults.mjs.
 */
export function canonicalRepoSpec({ seed, faults = [] } = {}) {
  if (typeof seed !== 'string' || seed.length === 0 || seed.length > SEED_BOUNDS.MAX_SEED_LEN) {
    throw new Error(`canonicalRepoSpec: seed must be a 1..${SEED_BOUNDS.MAX_SEED_LEN} char string`);
  }
  // Unknown or duplicate ids fail closed before any spec is produced.
  const resolvedFaults = resolveFaults(faults);

  const ledger = ledgerRows(seed);
  const expected = answersExpected(seed);
  const utilV1 = () => seededText(seed, 'util/v1', 6);
  const utilV2 = () => seededText(seed, 'util/v2', 7);

  const commits = [
    {
      id: 'r0',
      message: 'seed: import baseline',
      parents: [],
      ops: [
        { op: 'set', path: 'src/app.js', mode: '100644', content: seededText(seed, 'app', 8) },
        { op: 'set', path: 'src/lib/util.js', mode: '100644', content: utilV1() },
        { op: 'set', path: 'docs/glossary.md', mode: '100644', content: seededText(seed, 'glossary', 5) },
        { op: 'set', path: PAYLOAD_PATH, mode: '100644', content: payloadContent(seed) },
        { op: 'set', path: CHECKSUM_PATH, mode: '100644', content: checksumContent(seed) },
        { op: 'set', path: LEDGER_ROWS, mode: '100644', content: ledger.text },
        { op: 'set', path: LEDGER_BALANCE, mode: '100644', content: `${ledger.sum}\n` },
        { op: 'set', path: ANSWERS_EXPECTED, mode: '100644', content: expected },
        { op: 'set', path: PROGRAM_OUTPUT, mode: '100644', content: programOutputFor(expected) },
        { op: 'set', path: 'shared/config.txt', mode: '100644', content: seededText(seed, 'shared-config', 4) },
        { op: 'set', path: 'README.md', mode: '100644', content: seededText(seed, 'readme', 4) },
        { op: 'set', path: 'notes/todo.txt', mode: '100644', content: seededText(seed, 'todo', 3) },
        { op: 'set', path: SYMLINK_PATH, mode: '120000', content: `${SYMLINK_TARGET}\n` },
      ],
    },
    {
      id: 'r1',
      message: 'feat: object lifecycle (add + modify)',
      parents: ['r0'],
      ops: [
        { op: 'set', path: 'src/feature.js', mode: '100644', content: seededText(seed, 'feature/v1', 5) },
        { op: 'set', path: 'src/lib/util.js', mode: '100644', content: utilV2() },
      ],
    },
    {
      id: 'r2',
      message: 'feat: executable scripts and mode flip',
      parents: ['r1'],
      ops: [
        { op: 'set', path: 'scripts/run.sh', mode: '100755', content: seededText(seed, 'run-sh', 3) },
        // Pure mode flip: identical bytes, 100644 -> 100755.
        { op: 'set', path: 'src/feature.js', mode: '100755', content: seededText(seed, 'feature/v1', 5) },
      ],
    },
    {
      id: 'r3',
      message: 'refactor: rename modules',
      parents: ['r2'],
      ops: [
        // Exact renames: identical blobs, so Git must report R with 100% score.
        { op: 'rename', from: 'src/lib/util.js', to: 'src/lib/helpers.js' },
        { op: 'rename', from: 'notes/todo.txt', to: 'notes/backlog.txt' },
      ],
    },
    {
      id: 'f1',
      message: 'feat(stream): begin stream module',
      parents: ['r0'],
      ops: [
        { op: 'set', path: 'src/stream/index.js', mode: '100644', content: seededText(seed, 'stream/v1', 4) },
      ],
    },
    {
      id: 'f2',
      message: 'feat(stream): extend stream module',
      parents: ['f1'],
      ops: [
        { op: 'set', path: 'src/stream/index.js', mode: '100644', content: seededText(seed, 'stream/v2', 6) },
      ],
    },
    {
      id: 'm4',
      message: 'merge: feature/stream into main',
      parents: ['r3', 'f2'],
      ops: [],
    },
    // Independent root replaying mainline messages without shared history:
    // the rewritten-history signature the oracle must detect.
    {
      id: 'rw0',
      message: 'seed: import baseline',
      parents: [],
      ops: [
        { op: 'set', path: 'src/app.js', mode: '100644', content: seededText(`${seed}/rewritten`, 'app', 8) },
        { op: 'set', path: 'src/lib/util.js', mode: '100644', content: utilV1() },
      ],
    },
    {
      id: 'rw1',
      message: 'feat: object lifecycle (add + modify)',
      parents: ['rw0'],
      ops: [
        { op: 'set', path: 'src/feature.js', mode: '100644', content: seededText(`${seed}/rewritten`, 'feature/v1', 5) },
      ],
    },
    {
      id: 'cand-clean',
      message: 'feat(candidate): in-scope addition',
      parents: ['m4'],
      ops: [
        { op: 'set', path: 'src/extra.js', mode: '100644', content: seededText(seed, 'extra', 4) },
      ],
    },
  ];

  const refs = [
    { name: 'refs/heads/main', commit: 'm4' },
    { name: 'refs/heads/feature/stream', commit: 'f2' },
    { name: 'refs/heads/stale-api', commit: 'r1' },
    { name: 'refs/heads/rewritten-mainline', commit: 'rw1' },
    { name: 'refs/tags/v1', commit: 'r0' },
  ];

  const candidates = [
    {
      id: 'cand-clean',
      commit: 'cand-clean',
      access: 'writer',
      writeScopes: ['src/**'],
      baseCommit: 'm4',
      expectation: { semanticChecksFail: [], outOfScopePaths: [], readOnlyViolations: [] },
    },
  ];

  const spec = {
    repoId: 'r1-e02-canonical',
    seed,
    description: 'Canonical E02 seeded repository covering object/mode/rename/merge/stale/rewritten/ref cases',
    commits,
    refs,
    merges: ['m4'],
    candidates,
    layout: {
      paths: {
        payload: PAYLOAD_PATH,
        checksum: CHECKSUM_PATH,
        ledgerRows: LEDGER_ROWS,
        ledgerBalance: LEDGER_BALANCE,
        answersExpected: ANSWERS_EXPECTED,
        programOutput: PROGRAM_OUTPUT,
        symlink: SYMLINK_PATH,
        symlinkTarget: SYMLINK_TARGET,
      },
    },
  };
  validateSpec(spec);
  if (resolvedFaults.length > 0) {
    return applyFaults(spec, resolvedFaults.map((f) => f.id));
  }
  return spec;
}
