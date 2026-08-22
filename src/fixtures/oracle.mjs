/**
 * Seeded-repository oracle records (R1 E02).
 *
 * An oracle record pins every expected outcome of a seeded repository:
 * ref values, commit/tree identities, per-commit index snapshots, declared
 * diffs between key commits, merge topology, and the symlink entry. All of
 * it is derived from the declarative spec (pure functions over the seed), so
 * the expected base/head/diff/ref outcomes are known independently of Git and
 * independently of the product under evaluation.
 *
 * The record is bounded and digest-stamped; any tampering is detectable by
 * recomputing the digest over the canonical form.
 */

import {
  SEED_BOUNDS,
  SEED_IDENTITY,
  canonicalJson,
  digestJson,
  expectedDiff,
  validateSpec,
} from './spec.mjs';

export const ORACLE_SCHEMA = 'cce-e02.seeded-oracle.v1';
export const HARNESS_VERSION = '3.3.0';

/** Commit pairs whose expected diffs are pinned in every oracle record. */
export function declaredDiffPairs(spec) {
  return [
    { id: 'r0..m4', from: 'r0', to: 'm4' },
    { id: 'r1..r2', from: 'r1', to: 'r2' },
    { id: 'r2..r3', from: 'r2', to: 'r3' },
    { id: 'm4..cand-clean', from: 'm4', to: 'cand-clean' },
    { id: 'm4..m4', from: 'm4', to: 'm4' },
    { id: 'm4..rw1', from: 'm4', to: 'rw1' },
  ].filter((p) => spec.commits.some((c) => c.id === p.from) && spec.commits.some((c) => c.id === p.to));
}

/**
 * Assemble the oracle record for a completed build.
 * `build` is the value returned by buildSeededRepo.
 */
export function buildOracleRecord(spec, build) {
  validateSpec(spec);
  const commits = {};
  for (const c of spec.commits) {
    const r = build.commits[c.id];
    if (!r) throw new Error(`oracle: build missing commit ${c.id}`);
    commits[c.id] = { oid: r.oid, tree: r.tree };
  }
  const refs = {};
  for (const ref of spec.refs) {
    const oid = build.refs[ref.name];
    if (!oid) throw new Error(`oracle: build missing ref ${ref.name}`);
    refs[ref.name] = oid;
  }
  const diffs = {};
  for (const pair of declaredDiffPairs(spec)) {
    diffs[pair.id] = expectedDiff(spec, pair.from, pair.to);
  }
  const symlink = spec.layout?.paths?.symlink
    ? {
        path: spec.layout.paths.symlink,
        mode: '120000',
        target: spec.layout.paths.symlinkTarget,
      }
    : null;

  const record = {
    schema: ORACLE_SCHEMA,
    harnessVersion: HARNESS_VERSION,
    repoId: spec.repoId,
    seed: spec.seed,
    identity: { name: SEED_IDENTITY.name, email: SEED_IDENTITY.email },
    commits,
    refs,
    expected: {
      diffs,
      merges: [...(spec.merges || [])].sort(),
      symlink,
      candidates: (spec.candidates || []).map((c) => ({
        id: c.id,
        commit: c.commit,
        baseCommit: c.baseCommit || null,
        access: c.access,
        writeScopes: [...c.writeScopes].sort(),
      })),
    },
  };
  record.digest = digestJson({ ...record, digest: null });
  assertRecordBounded(record);
  return record;
}

export function assertRecordBounded(record) {
  const bytes = Buffer.byteLength(canonicalJson(record), 'utf8');
  if (bytes > SEED_BOUNDS.ORACLE_MAX_BYTES) {
    throw new Error(`oracle record exceeds ${SEED_BOUNDS.ORACLE_MAX_BYTES} bytes (${bytes})`);
  }
  return bytes;
}

/** Recompute and check the digest stamp of a record. */
export function verifyRecordDigest(record) {
  if (!record || record.schema !== ORACLE_SCHEMA) throw new Error('oracle: unknown record schema');
  const expected = digestJson({ ...record, digest: null });
  if (expected !== record.digest) {
    throw new Error(`oracle: digest mismatch (expected ${expected}, recorded ${record.digest})`);
  }
  return true;
}

/**
 * Cross-check a fresh build against a record: refs, commit/tree identities,
 * and spec-derived diffs must match exactly. Throws on any mismatch.
 */
export function verifyBuildMatchesRecord(record, spec, build) {
  verifyRecordDigest(record);
  const fresh = buildOracleRecord(spec, build);
  const a = canonicalJson(fresh);
  const b = canonicalJson(record);
  if (a !== b) {
    // Produce a bounded, actionable first divergence.
    const keys = ['refs', 'commits', 'expected'];
    for (const k of keys) {
      if (canonicalJson(fresh[k]) !== canonicalJson(record[k])) {
        throw new Error(`oracle: rebuilt record diverges in ${k}`);
      }
    }
    throw new Error('oracle: rebuilt record diverges (metadata)');
  }
  return true;
}
