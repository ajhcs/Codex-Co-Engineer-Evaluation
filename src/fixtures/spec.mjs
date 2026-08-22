/**
 * Deterministic seeded repository specifications (R1 E02).
 *
 * A seeded repository is fully described by a declarative spec that is a pure
 * function of its seed string. Every commit, file content, mode, rename, and
 * ref value is derived deterministically, so building the same spec twice —
 * in any directory, on any host — yields byte-identical Git objects and
 * therefore identical commit/tree/blob SHAs and ref values.
 *
 * The spec is also the independent oracle input: expected diffs, changed
 * paths, modes, rename pairs, and merge topology are derived here from the
 * declared operations, never by asking Git what changed. The builder and the
 * oracle cross-check Git reality against these declared expectations.
 *
 * Trust boundary: this module imports no product internals and no network or
 * time source. All content comes from a SHA-256 counter expansion of the
 * seed. All sizes are bounded.
 */

import { createHash } from 'node:crypto';
import { isSafeRelativePath } from '../manifest/schema.mjs';

/** Bounded sizes for seeded repositories. */
export const SEED_BOUNDS = Object.freeze({
  MAX_SEED_LEN: 64,
  MAX_PATH_LEN: 200,
  MAX_FILE_BYTES: 64 * 1024,
  MAX_FILES_PER_COMMIT: 64,
  MAX_COMMITS: 64,
  MAX_CONTENT_LINES: 512,
  ORACLE_MAX_BYTES: 256 * 1024,
  /** Fixed epoch base (seconds). Fixture dates never depend on wall clock. */
  EPOCH_BASE: 1_720_000_000,
  /** Seconds between consecutive fixture commits. */
  STEP_SECONDS: 60,
});

export const SEED_IDENTITY = Object.freeze({
  name: 'cce-eval-fixture',
  email: 'fixture@cce-eval.invalid',
});

const GIT_MODES = Object.freeze(['100644', '100755', '120000']);
const SEED_DOMAIN = 'cce-e02-seeded-repo-v1';

function assertBounded(condition, message) {
  if (!condition) throw new Error(`seeded spec: ${message}`);
}

/** Deterministic 32-byte block: sha256(domain|seed|label|counter). */
export function seedBlock(seed, label, counter) {
  assertBounded(typeof seed === 'string' && seed.length > 0 && seed.length <= SEED_BOUNDS.MAX_SEED_LEN,
    'seed must be a 1..64 char string');
  assertBounded(Number.isInteger(counter) && counter >= 0 && counter <= 0xffffffff,
    'counter must be a non-negative 32-bit integer');
  const h = createHash('sha256');
  h.update(SEED_DOMAIN);
  h.update('\0');
  h.update(seed);
  h.update('\0');
  h.update(String(label));
  h.update('\0');
  h.update(Buffer.from([counter >>> 24, (counter >>> 16) & 0xff, (counter >>> 8) & 0xff, counter & 0xff]));
  return h.digest();
}

/** Deterministic lowercase hex string of n characters derived from the seed. */
export function seedHex(seed, label, n) {
  assertBounded(Number.isInteger(n) && n > 0 && n <= 4096, 'hex length must be 1..4096');
  let out = '';
  let counter = 0;
  while (out.length < n) {
    out += seedBlock(seed, label, counter).toString('hex');
    counter += 1;
  }
  return out.slice(0, n);
}

/**
 * Deterministic line-oriented text content. Line-oriented content keeps diffs
 * meaningful (rename detection, partial modifications) and is stable ASCII.
 */
export function seededText(seed, label, lines) {
  assertBounded(Number.isInteger(lines) && lines > 0 && lines <= SEED_BOUNDS.MAX_CONTENT_LINES,
    `lines must be 1..${SEED_BOUNDS.MAX_CONTENT_LINES}`);
  const out = [];
  for (let i = 0; i < lines; i += 1) {
    out.push(`${label}#${String(i).padStart(3, '0')} ${seedHex(seed, `${label}/${i}`, 8)}`);
  }
  return `${out.join('\n')}\n`;
}

/** Deterministic commit date for a global step index (never wall clock). */
export function stepDate(step) {
  assertBounded(Number.isInteger(step) && step >= 0, 'step must be a non-negative integer');
  const epoch = SEED_BOUNDS.EPOCH_BASE + step * SEED_BOUNDS.STEP_SECONDS;
  return `@${epoch} +0000`;
}

function validateOps(commit) {
  assertBounded(Array.isArray(commit.ops), `commit ${commit.id}: ops must be an array`);
  assertBounded(commit.ops.length <= SEED_BOUNDS.MAX_FILES_PER_COMMIT,
    `commit ${commit.id}: too many ops`);
  for (const op of commit.ops) {
    if (op.op === 'set') {
      assertBounded(isSafeRelativePath(op.path), `commit ${commit.id}: unsafe path ${op.path}`);
      assertBounded(op.path.length <= SEED_BOUNDS.MAX_PATH_LEN, `commit ${commit.id}: path too long`);
      assertBounded(!op.path.split('/').includes('.git'), `commit ${commit.id}: .git path rejected`);
      assertBounded(GIT_MODES.includes(op.mode), `commit ${commit.id}: bad mode ${op.mode} for ${op.path}`);
      assertBounded(Buffer.isBuffer(op.content) || typeof op.content === 'string',
        `commit ${commit.id}: content required for ${op.path}`);
      const bytes = Buffer.isBuffer(op.content) ? op.content : Buffer.from(op.content, 'utf8');
      assertBounded(bytes.length <= SEED_BOUNDS.MAX_FILE_BYTES,
        `commit ${commit.id}: content exceeds ${SEED_BOUNDS.MAX_FILE_BYTES} bytes for ${op.path}`);
    } else if (op.op === 'rm') {
      assertBounded(isSafeRelativePath(op.path), `commit ${commit.id}: unsafe path ${op.path}`);
    } else if (op.op === 'rename') {
      assertBounded(isSafeRelativePath(op.from) && isSafeRelativePath(op.to),
        `commit ${commit.id}: unsafe rename ${op.from} -> ${op.to}`);
      assertBounded(op.from !== op.to, `commit ${commit.id}: degenerate rename`);
    } else {
      throw new Error(`seeded spec: unknown op ${op.op} in commit ${commit.id}`);
    }
  }
}

/**
 * Validate a declarative repo spec. A spec is:
 * {
 *   repoId, seed, description,
 *   commits: [{ id, message, parents: [commitId...], ops: [...] }],
 *   refs: [{ name: 'refs/heads/main', commit: commitId }],
 *   merges: [commitId...],                       // declared merge commits
 *   candidates: [{ id, commit, access, writeScopes }], // lane candidates
 * }
 * Only declared merges may exist; the oracle fails any other merge commit.
 */
export function validateSpec(spec) {
  assertBounded(spec !== null && typeof spec === 'object' && !Array.isArray(spec), 'spec must be an object');
  assertBounded(typeof spec.repoId === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(spec.repoId),
    'repoId must match id pattern');
  assertBounded(typeof spec.seed === 'string' && spec.seed.length > 0, 'seed required');
  assertBounded(Array.isArray(spec.commits) && spec.commits.length > 0
    && spec.commits.length <= SEED_BOUNDS.MAX_COMMITS, 'commits must be 1..64 entries');
  const byId = new Map();
  for (const c of spec.commits) {
    assertBounded(typeof c.id === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(c.id),
      'commit id must match id pattern');
    assertBounded(!byId.has(c.id), `duplicate commit id ${c.id}`);
    assertBounded(typeof c.message === 'string' && c.message.length > 0 && c.message.length <= 256,
      `commit ${c.id}: message must be 1..256 chars`);
    assertBounded(Array.isArray(c.parents) && c.parents.length >= 0 && c.parents.length <= 2,
      `commit ${c.id}: parents must have 0..2 entries (octopus merges rejected)`);
    validateOps(c);
    byId.set(c.id, c);
  }
  for (const c of spec.commits) {
    for (const p of c.parents) {
      assertBounded(byId.has(p), `commit ${c.id}: unknown parent ${p}`);
    }
  }
  assertBounded(Array.isArray(spec.refs) && spec.refs.length > 0, 'refs required');
  const seenRefs = new Set();
  for (const r of spec.refs) {
    assertBounded(typeof r.name === 'string' && /^refs\/(heads|tags)\/[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/.test(r.name),
      `bad ref name ${r.name}`);
    assertBounded(!seenRefs.has(r.name), `duplicate ref ${r.name}`);
    assertBounded(byId.has(r.commit), `ref ${r.name}: unknown commit ${r.commit}`);
    seenRefs.add(r.name);
  }
  const merges = spec.merges || spec.commits.filter((c) => c.parents.length === 2).map((c) => c.id);
  for (const m of merges) {
    assertBounded(byId.has(m), `declared merge ${m} is not a commit`);
    assertBounded(byId.get(m).parents.length === 2, `declared merge ${m} is not a two-parent commit`);
  }
  for (const c of spec.commits) {
    if (c.parents.length === 2) {
      assertBounded(merges.includes(c.id), `undeclared merge commit ${c.id}`);
    }
  }
  for (const cand of spec.candidates || []) {
    assertBounded(typeof cand.id === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(cand.id),
      'candidate id must match id pattern');
    assertBounded(byId.has(cand.commit), `candidate ${cand.id}: unknown commit`);
    assertBounded(Array.isArray(cand.writeScopes), `candidate ${cand.id}: writeScopes must be array`);
    assertBounded(cand.access === 'writer' || cand.access === 'read_only',
      `candidate ${cand.id}: access must be writer|read_only`);
  }
  return true;
}

/**
 * Expected diff between two commits, derived purely from declared ops by
 * replaying the virtual index. Returns sorted changes:
 * [{ op: 'A'|'M'|'D'|'T'|'R100', path, oldPath?, oldMode, newMode }]
 * Rename+edit is reported as R (content drift does not change the declared
 * status letter; blob equality is checked separately by the oracle).
 */
export function expectedDiff(spec, fromId, toId) {
  validateSpec(spec);
  const byId = new Map(spec.commits.map((c) => [c.id, c]));
  if (!byId.has(fromId) || !byId.has(toId)) throw new Error('expectedDiff: unknown commit id');
  const before = replayIndex(byId, fromId);
  const after = replayIndex(byId, toId);

  // Renames declared on commits exclusive to the toId ancestry become R
  // entries carrying their declared path pair and blob identities.
  const ancestryFrom = collectAncestry(byId, fromId);
  const exclusive = [...collectAncestry(byId, toId)].filter((id) => !ancestryFrom.has(id));
  const renames = [];
  for (const id of exclusive) {
    for (const op of byId.get(id).ops) {
      if (op.op === 'rename') {
        // Blob identities are taken from the range endpoints: the source as
        // it exists at fromId, the target as it exists at toId. Narrow pairs
        // therefore declare pure renames (identical oids), while wide ranges
        // honestly declare rename-with-drift.
        const src = before.get(op.from);
        const dst = after.get(op.to);
        renames.push({
          op: 'R',
          path: op.to,
          oldPath: op.from,
          oldMode: src ? src.mode : null,
          newMode: dst ? dst.mode : null,
          oldOid: src ? src.oid : null,
          newOid: dst ? dst.oid : null,
        });
      }
    }
  }
  const renamedTargets = new Set(renames.map((r) => r.path));
  const renamedSources = new Set(renames.map((r) => r.oldPath));

  const paths = new Set([...before.keys(), ...after.keys()]);
  const changes = [];
  for (const path of paths) {
    if (renamedTargets.has(path) || renamedSources.has(path)) continue;
    const b = before.get(path);
    const a = after.get(path);
    if (b && !a) {
      changes.push({ op: 'D', path, oldPath: null, oldMode: b.mode, newMode: null, oldOid: b.oid, newOid: null });
    } else if (!b && a) {
      changes.push({ op: 'A', path, oldPath: null, oldMode: null, newMode: a.mode, oldOid: null, newOid: a.oid });
    } else if (b.mode !== a.mode || b.oid !== a.oid) {
      const op = modeKind(b.mode) === modeKind(a.mode) ? 'M' : 'T';
      changes.push({ op, path, oldPath: null, oldMode: b.mode, newMode: a.mode, oldOid: b.oid, newOid: a.oid });
    }
  }
  for (const r of renames) changes.push(r);
  changes.sort((x, y) => {
    const keyOf = (c) => c.oldPath || c.path;
    return keyOf(x) < keyOf(y) ? -1 : keyOf(x) > keyOf(y) ? 1 : 0;
  });
  return changes;
}

function modeKind(mode) {
  return mode === '120000' ? 'symlink' : 'file';
}

/** Replay all ops reachable from commitId into a path -> {mode, oid} map. */
function replayIndex(byId, commitId) {
  const index = new Map();
  const seen = new Set();
  const walk = (id) => {
    if (seen.has(id)) return;
    seen.add(id);
    for (const p of byId.get(id).parents) walk(p);
    for (const op of byId.get(id).ops) {
      if (op.op === 'set') {
        index.set(op.path, { mode: op.mode, oid: gitBlobOid(op.content) });
      } else if (op.op === 'rm') {
        index.delete(op.path);
      } else if (op.op === 'rename') {
        const entry = index.get(op.from);
        if (!entry) throw new Error(`expectedDiff: rename source ${op.from} absent at ${id}`);
        index.delete(op.from);
        index.set(op.to, entry);
      }
    }
  };
  walk(commitId);
  return index;
}

function collectAncestry(byId, commitId) {
  const seen = new Set();
  const walk = (id) => {
    if (seen.has(id)) return;
    seen.add(id);
    for (const p of byId.get(id).parents) walk(p);
  };
  walk(commitId);
  return seen;
}

/** Canonical JSON serialization (sorted keys, no whitespace) for digests. */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function digestJson(value) {
  return createHash('sha256').update(canonicalJson(value)).digest('hex');
}

/**
 * Independent Git blob OID computation: sha1("blob <byteLen>\0" + bytes).
 * This lets the spec declare expected blob identities without consulting any
 * Git binary, keeping base/head/diff outcomes known independently.
 */
export function gitBlobOid(content) {
  const bytes = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
  const header = Buffer.from(`blob ${bytes.length}\0`, 'utf8');
  return createHash('sha1').update(Buffer.concat([header, bytes])).digest('hex');
}

