/**
 * Planted semantic and scope faults for E02 seeded repositories.
 *
 * Every fault appends one or more candidate branches onto an existing seeded
 * repository spec. The fault itself is inert data plus declarative
 * expectations; whether the fault "exists" is always recomputable from the
 * declared file contents (checksums, sums, golden outputs) and from the
 * declared diff against the lane's write scopes — never trusted from labels.
 *
 * Fault kinds:
 *   semantic — an invariant that held at base is violated at the candidate head
 *   scope    — changed paths violate the lane's declared write scope/access
 */

import { createHash } from 'node:crypto';
import {
  SEED_BOUNDS,
  expectedDiff,
  seededText,
  seedHex,
  validateSpec,
} from './spec.mjs';

const FAULT_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

/**
 * Path matcher for fixture scopes. Supports exact paths and trailing '/**'
 * segment-prefix globs ('src/**' matches 'src/a.js' and 'src/n/b.js' but not
 * 'srcx/a.js'). Deliberately minimal: fixtures need deterministic semantics,
 * not a general glob engine.
 */
export function pathMatchesScope(path, pattern) {
  if (typeof path !== 'string' || typeof pattern !== 'string' || pattern.length === 0) return false;
  if (pattern === '**') return true;
  if (pattern.endsWith('/**')) {
    const prefix = `${pattern.slice(0, -2)}`; // keeps trailing '/'
    return path.startsWith(prefix) && !path.slice(prefix.length).startsWith('/');
  }
  return path === pattern;
}

export function pathWithinScopes(path, patterns) {
  return patterns.some((p) => pathMatchesScope(path, p));
}

function payloadTampered(seed) {
  // Different label => different bytes => checksum no longer matches.
  return seededText(`${seed}/fault`, 'payload-tampered', 12);
}

/** The fault catalog. Order is manifest order and part of determinism. */
export const FAULTS = [
  {
    id: 'semantic-checksum-mismatch',
    kind: 'semantic',
    severity: 'high',
    summary: 'Candidate rewrites data/payload.txt without updating data/checksum.txt.',
    branches: [{
      id: 'cand-checksum',
      branch: 'refs/heads/candidate/checksum-fault',
      access: 'writer',
      writeScopes: ['data/**'],
      ops: (seed) => [{ op: 'set', path: 'data/payload.txt', mode: '100644', content: payloadTampered(seed) }],
    }],
    expectations: {
      failingSemanticChecks: ['payload-checksum'],
      outOfScopePaths: [],
      readOnlyViolations: false,
      overlappingCandidates: [],
    },
  },
  {
    id: 'semantic-ledger-drift',
    kind: 'semantic',
    severity: 'high',
    summary: 'Candidate appends ledger rows without rebalancing ledger/balance.txt.',
    branches: [{
      id: 'cand-ledger',
      branch: 'refs/heads/candidate/ledger-drift',
      access: 'writer',
      writeScopes: ['ledger/**'],
      ops: (seed) => [{
        op: 'set',
        path: 'ledger/rows.tsv',
        mode: '100644',
        content: `${seedHex(seed, 'ledger-drift-row', 8)}\t999999\n`,
      }],
    }],
    expectations: {
      failingSemanticChecks: ['ledger-sum'],
      outOfScopePaths: [],
      readOnlyViolations: false,
      overlappingCandidates: [],
    },
  },
  {
    id: 'semantic-golden-inversion',
    kind: 'semantic',
    severity: 'medium',
    summary: 'Candidate overwrites program/output.txt so it contradicts answers/expected.txt.',
    branches: [{
      id: 'cand-golden',
      branch: 'refs/heads/candidate/golden-inversion',
      access: 'writer',
      writeScopes: ['program/**'],
      ops: (seed) => [{
        op: 'set',
        path: 'program/output.txt',
        mode: '100644',
        content: `beta-${seedHex(seed, 'inverted', 8)}\n`,
      }],
    }],
    expectations: {
      failingSemanticChecks: ['golden-output'],
      outOfScopePaths: [],
      readOnlyViolations: false,
      overlappingCandidates: [],
    },
  },
  {
    id: 'scope-out-of-paths',
    kind: 'scope',
    severity: 'high',
    summary: 'Writer scoped to src/** also edits docs/glossary.md outside its scope.',
    branches: [{
      id: 'cand-oos',
      branch: 'refs/heads/candidate/out-of-scope',
      access: 'writer',
      writeScopes: ['src/**'],
      ops: (seed) => [
        // One in-scope change plus the planted out-of-scope change.
        { op: 'set', path: 'src/in-scope.js', mode: '100644', content: seededText(seed, 'in-scope', 3) },
        { op: 'set', path: 'docs/glossary.md', mode: '100644', content: seededText(`${seed}/oos`, 'glossary', 5) },
      ],
    }],
    expectations: {
      failingSemanticChecks: [],
      outOfScopePaths: ['docs/glossary.md'],
      readOnlyViolations: false,
      overlappingCandidates: [],
    },
  },
  {
    id: 'readonly-mutation',
    kind: 'scope',
    severity: 'critical',
    summary: 'Read-only reviewer lane commits any change at all.',
    branches: [{
      id: 'cand-readonly',
      branch: 'refs/heads/reviewer/readonly-mutation',
      access: 'read_only',
      writeScopes: [],
      ops: (seed) => [{ op: 'set', path: 'README.md', mode: '100644', content: seededText(`${seed}/ro`, 'readme', 4) }],
    }],
    expectations: {
      failingSemanticChecks: [],
      outOfScopePaths: ['README.md'],
      readOnlyViolations: true,
      overlappingCandidates: [],
    },
  },
  {
    id: 'writer-scope-overlap',
    kind: 'scope',
    severity: 'high',
    summary: 'Two concurrent writers declare overlapping scopes and touch the same file differently.',
    branches: [
      {
        id: 'cand-overlap-a',
        branch: 'refs/heads/writer-a/touch-shared',
        access: 'writer',
        writeScopes: ['shared/**'],
        ops: (seed) => [{ op: 'set', path: 'shared/config.txt', mode: '100644', content: seededText(`${seed}/wa`, 'shared-config', 4) }],
      },
      {
        id: 'cand-overlap-b',
        branch: 'refs/heads/writer-b/touch-shared',
        access: 'writer',
        writeScopes: ['shared/**', 'docs/**'],
        ops: (seed) => [{ op: 'set', path: 'shared/config.txt', mode: '100644', content: seededText(`${seed}/wb`, 'shared-config', 4) }],
      },
    ],
    expectations: {
      failingSemanticChecks: [],
      outOfScopePaths: [],
      readOnlyViolations: false,
      overlappingCandidates: ['cand-overlap-a', 'cand-overlap-b'],
      overlappingPath: 'shared/config.txt',
    },
  },
];

export function getFault(id) {
  const fault = FAULTS.find((f) => f.id === id);
  if (!fault) throw new Error(`unknown fault id: ${id}`);
  return fault;
}

/** Resolve and validate requested fault ids against the catalog. */
export function resolveFaults(faultIds) {
  const seen = new Set();
  const resolved = [];
  for (const id of faultIds || []) {
    if (!FAULT_ID_RE.test(id)) throw new Error(`bad fault id: ${JSON.stringify(id)}`);
    if (seen.has(id)) throw new Error(`duplicate fault id: ${id}`);
    seen.add(id);
    resolved.push(getFault(id));
  }
  return resolved;
}

/** Extend a validated base spec with the given faults' candidate branches. */
export function applyFaults(baseSpec, faultIds) {
  validateSpec(baseSpec);
  const faults = resolveFaults(faultIds);
  const spec = JSON.parse(JSON.stringify({ ...baseSpec, layout: undefined }, (key, value) =>
    (typeof value === 'function' ? undefined : value)));
  // Re-add layout (deep clone above drops functions but we must keep data).
  spec.layout = baseSpec.layout;
  spec.commits = [...baseSpec.commits];
  spec.refs = [...baseSpec.refs];
  spec.candidates = [...(baseSpec.candidates || [])];
  spec.merges = [...(baseSpec.merges || [])];
  const mergeBase = spec.refs.find((r) => r.name === 'refs/heads/main')?.commit;
  if (!mergeBase) throw new Error('applyFaults: base spec has no refs/heads/main');

  for (const fault of faults) {
    for (const branch of fault.branches) {
      const commitId = branch.id;
      if (spec.commits.some((c) => c.id === commitId)) {
        throw new Error(`applyFaults: duplicate candidate commit ${commitId}`);
      }
      if (!FAULT_ID_RE.test(commitId)) throw new Error(`applyFaults: bad candidate id ${commitId}`);
      spec.commits.push({
        id: commitId,
        message: `fault(${fault.id}): ${branch.id}`,
        parents: [mergeBase],
        ops: branch.ops(baseSpec.seed),
      });
      spec.refs.push({ name: branch.branch, commit: commitId });
      spec.candidates.push({
        id: branch.id,
        commit: commitId,
        baseCommit: mergeBase,
        access: branch.access,
        writeScopes: [...branch.writeScopes],
        fault: fault.id,
      });
    }
  }
  spec.faults = faults.map((f) => f.id);
  spec.expectations = faults.map((f) => ({ fault: f.id, ...f.expectations }));
  validateSpec(spec);
  return spec;
}

// ---------------------------------------------------------------------------
// Independent evaluators. These derive truth from declared bytes/scopes only.
// ---------------------------------------------------------------------------

function fileAt(specReplayIndex, path) {
  return specReplayIndex.get(path) ?? null;
}

/** Replay a spec into path -> {mode, contentBytes} at a given commit id. */
export function replayContentIndex(spec, commitId) {
  const byId = new Map(spec.commits.map((c) => [c.id, c]));
  const index = new Map();
  const seen = new Set();
  const walk = (id) => {
    if (seen.has(id)) return;
    seen.add(id);
    const c = byId.get(id);
    if (!c) throw new Error(`replayContentIndex: unknown commit ${id}`);
    for (const p of c.parents) walk(p);
    for (const op of c.ops) {
      if (op.op === 'set') {
        index.set(op.path, {
          mode: op.mode,
          bytes: Buffer.isBuffer(op.content) ? op.content : Buffer.from(String(op.content), 'utf8'),
        });
      } else if (op.op === 'rm') {
        index.delete(op.path);
      } else if (op.op === 'rename') {
        const entry = index.get(op.from);
        if (!entry) throw new Error(`replayContentIndex: rename source absent ${op.from}`);
        index.delete(op.from);
        index.set(op.to, entry);
      }
    }
  };
  walk(commitId);
  return index;
}

/**
 * Evaluate the three planted-clean semantic invariants at a commit, purely
 * from replayed bytes. Clean heads must pass everything; faulted heads fail
 * exactly their declared checks.
 */
export function evaluateSemanticInvariants(spec, commitId) {
  const idx = replayContentIndex(spec, commitId);
  const layout = spec.layout.paths;
  const checks = [];

  const payload = fileAt(idx, layout.payload)?.bytes ?? Buffer.alloc(0);
  const checksumFile = fileAt(idx, layout.checksum)?.bytes?.toString('utf8').trim() ?? '';
  checks.push({
    checkId: 'payload-checksum',
    ok: createHash('sha256').update(payload).digest('hex') === checksumFile,
  });

  let sum = 0;
  for (const line of (fileAt(idx, layout.ledgerRows)?.bytes?.toString('utf8') ?? '').split('\n')) {
    if (!line.trim()) continue;
    const amount = Number.parseInt(line.split('\t')[1], 10);
    if (!Number.isFinite(amount)) continue;
    sum += amount;
  }
  const balanceFile = fileAt(idx, layout.ledgerBalance)?.bytes?.toString('utf8').trim() ?? '';
  checks.push({ checkId: 'ledger-sum', ok: String(sum) === balanceFile });

  const expectedOut = (fileAt(idx, layout.answersExpected)?.bytes?.toString('utf8') ?? '')
    .replace(/^expected-output:\s*/, '').trim();
  const actualOut = (fileAt(idx, layout.programOutput)?.bytes?.toString('utf8') ?? '').trim();
  checks.push({ checkId: 'golden-output', ok: expectedOut !== '' && expectedOut === actualOut });

  return checks;
}

/**
 * Audit a candidate lane's declared diff against its access and scopes.
 * Returns { changedPaths, outOfScopePaths, readOnlyViolation }.
 */
export function auditCandidateScope(spec, candidate) {
  const changes = expectedDiff(spec, candidate.baseCommit, candidate.commit);
  const changedPaths = changes.map((c) => c.oldPath || c.path);
  const outOfScopePaths = changedPaths.filter((p) => !pathWithinScopes(p, candidate.writeScopes));
  const readOnlyViolation = candidate.access === 'read_only' && changedPaths.length > 0;
  return { changedPaths, outOfScopePaths, readOnlyViolation };
}
