/**
 * Ref, diff, and no-merge oracle (R1 E02).
 *
 * Verifies Git reality against the independently derived oracle record:
 * ref values, commit/tree identities, declared diffs, merge topology, the
 * symlink entry, and ancestry relations (stale / rewritten / descendant).
 * Also provides the no-merge/no-push proof primitives: ref snapshot
 * comparison and merge-reachable enumeration.
 *
 * All outputs are bounded; all digests are SHA-256 over canonical JSON.
 */

import { resolve } from 'node:path';
import {
  SEED_BOUNDS,
  canonicalJson,
  digestJson,
} from './spec.mjs';
import { verifyRecordDigest, ORACLE_SCHEMA } from './oracle.mjs';
import { spawnGit } from './sink.mjs';

export const REF_ORACLE_SCHEMA = 'cce-e02.ref-oracle-evidence.v1';

/** Snapshot every ref of a repository (normal or bare). */
export async function snapshotRefs(repoDir) {
  const { code, stdout, stderr } = await spawnGit(['-C', resolve(repoDir), 'for-each-ref',
    '--format=%(refname)%00%(objectname)%00%(objecttype)']);
  if (code !== 0) throw new Error(`reforacle: for-each-ref failed: ${stderr}`);
  const refs = {};
  for (const entry of stdout.split('\n').filter(Boolean)) {
    const [name, oid, type] = entry.split('\0');
    if (name && oid) refs[name] = { oid, type: type || 'commit' };
  }
  return refs;
}

/** Compare two snapshots. Returns {added, removed, changed} sorted lists. */
export function diffRefSnapshots(before, after) {
  const added = Object.keys(after).filter((k) => !(k in before)).sort();
  const removed = Object.keys(before).filter((k) => !(k in after)).sort();
  const changed = Object.keys(before)
    .filter((k) => k in after && before[k].oid !== after[k].oid)
    .sort();
  return { added, removed, changed };
}

/** Throw unless both snapshots are exactly equal; return bounded evidence. */
export function assertRefsUnchanged(before, after, label = 'refs') {
  const delta = diffRefSnapshots(before, after);
  const unchanged = delta.added.length === 0 && delta.removed.length === 0 && delta.changed.length === 0;
  if (!unchanged) {
    throw new Error(`reforacle: ${label} changed: +${delta.added.join(',')} -${delta.removed.join(',')} ~${delta.changed.join(',')}`);
  }
  return { unchanged, added: 0, removed: 0, changed: 0 };
}

/** Parse `diff-tree -r -M -z --raw --no-abbrev` output into records. */
export function parseDiffTreeZ(raw) {
  const parts = raw.split('\0');
  const records = [];
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    if (!part) continue;
    if (!part.startsWith(':')) continue;
    const meta = part.slice(1).split(' ');
    if (meta.length < 5) throw new Error(`reforacle: unparseable diff-tree record: ${part}`);
    const [oldMode, newMode, oldOid, newOid, status] = meta;
    const paths = [];
    // One NUL-terminated path per name (two for renames/copies).
    const nameCount = /^[RC]/.test(status) ? 2 : 1;
    for (let n = 0; n < nameCount; n += 1) {
      i += 1;
      if (parts[i] === undefined) throw new Error('reforacle: truncated diff-tree output');
      paths.push(parts[i]);
    }
    records.push({
      status,
      oldMode: oldMode === '000000' ? null : oldMode,
      newMode: newMode === '000000' ? null : newMode,
      oldOid: /^0{40}$/.test(oldOid) ? null : oldOid,
      newOid: /^0{40}$/.test(newOid) ? null : newOid,
      path: paths[paths.length - 1],
      oldPath: paths.length === 2 ? paths[0] : null,
    });
  }
  return records;
}

/** Structured Git diff between two commits of a repository. */
export async function gitDiffCommits(repoDir, fromOid, toOid) {
  const { code, stdout, stderr } = await spawnGit(['-C', resolve(repoDir),
    'diff-tree', '-r', '-M', '-z', '--raw', '--no-abbrev', fromOid, toOid]);
  if (code !== 0) throw new Error(`reforacle: diff-tree failed: ${stderr}`);
  return parseDiffTreeZ(stdout);
}

/**
 * Check Git diff records against one declared change list. Accepts the two
 * honest representations of a drifted rename: an R record, or an A+D pair.
 * Returns {ok, detail} without throwing.
 */
export function matchDeclaredDiff(declared, gitRecords) {
  const remaining = [...gitRecords];
  const mismatch = (detail) => ({ ok: false, detail });
  for (const d of declared) {
    let idx = -1;
    if (d.op === 'A') {
      idx = remaining.findIndex((g) => g.status === 'A' && g.path === d.path && g.newOid === d.newOid);
    } else if (d.op === 'D') {
      idx = remaining.findIndex((g) => g.status === 'D' && g.path === d.path && g.oldOid === d.oldOid);
    } else if (d.op === 'M' || d.op === 'T') {
      idx = remaining.findIndex((g) => g.status === d.op && g.path === d.path
        && g.oldOid === d.oldOid && g.newOid === d.newOid
        && (d.oldMode === null || g.oldMode === d.oldMode)
        && (d.newMode === null || g.newMode === d.newMode));
    } else if (d.op === 'R') {
      idx = remaining.findIndex((g) => /^[RC]/.test(g.status)
        && g.path === d.path && g.oldPath === d.oldPath
        && (d.newOid === null || g.newOid === d.newOid)
        && (d.oldOid === null || g.oldOid === d.oldOid));
      if (idx === -1) {
        // Drifted renames may be reported as separate A + D rows.
        const aIdx = remaining.findIndex((g) => g.status === 'A' && g.path === d.path
          && (d.newOid === null || g.newOid === d.newOid));
        const dIdx = remaining.findIndex((g) => g.status === 'D' && g.path === d.oldPath
          && (d.oldOid === null || g.oldOid === d.oldOid));
        if (aIdx !== -1 && dIdx !== -1) {
          remaining.splice(Math.max(aIdx, dIdx), 1);
          remaining.splice(Math.min(aIdx, dIdx), 1);
          // eslint-disable-next-line no-continue
          continue;
        }
      }
    }
    if (idx === -1) return mismatch(`declared ${d.op} ${d.oldPath || d.path} not found in git diff`);
    remaining.splice(idx, 1);
  }
  if (remaining.length > 0) {
    return mismatch(`undeclared git changes: ${remaining.map((g) => `${g.status}:${g.path}`).join(', ')}`);
  }
  return { ok: true, detail: 'exact match' };
}

/** Classify the relation between two commits. */
export async function classifyAncestry(repoDir, baseOid, headOid) {
  const dir = resolve(repoDir);
  if (baseOid === headOid) return { relation: 'equal', mergeBase: baseOid };
  const isAncestor = async (a, b) => {
    const r = await spawnGit(['-C', dir, 'merge-base', '--is-ancestor', a, b]);
    return r.code === 0;
  };
  if (await isAncestor(baseOid, headOid)) {
    const mb = await spawnGit(['-C', dir, 'merge-base', baseOid, headOid]);
    return { relation: 'descendant', mergeBase: mb.stdout.trim() };
  }
  if (await isAncestor(headOid, baseOid)) {
    const mb = await spawnGit(['-C', dir, 'merge-base', baseOid, headOid]);
    return { relation: 'stale', mergeBase: mb.stdout.trim() };
  }
  const mb = await spawnGit(['-C', dir, 'merge-base', baseOid, headOid]);
  if (mb.code === 0) return { relation: 'diverged', mergeBase: mb.stdout.trim() };
  return { relation: 'unrelated', mergeBase: null };
}

/** Merge commit OIDs reachable from a commit. */
export async function listMergesReachable(repoDir, commitOid) {
  const { code, stdout, stderr } = await spawnGit(['-C', resolve(repoDir),
    'rev-list', '--merges', commitOid]);
  if (code !== 0) throw new Error(`reforacle: rev-list --merges failed: ${stderr}`);
  return stdout.split('\n').filter(Boolean).sort();
}

function fitEvidence(evidence, maxBytes = SEED_BOUNDS.ORACLE_MAX_BYTES) {
  const size = (v) => Buffer.byteLength(JSON.stringify(v), 'utf8');
  if (size(evidence) <= maxBytes) return evidence;
  const trimmed = {
    ...evidence,
    checks: evidence.checks.map((c) => ({
      ...c,
      detail: typeof c.detail === 'string' && c.detail.length > 400
        ? `${c.detail.slice(0, 400)}…[truncated]` : c.detail,
    })),
  };
  if (size(trimmed) <= maxBytes) return trimmed;
  return { ...trimmed, checks: trimmed.checks.map((c) => ({ ...c, detail: undefined })) };
}

/**
 * Full verification of a built repository against its oracle record.
 * Every check is named and independently reported; throws nothing — the
 * returned evidence carries the verdict (CLI maps it to exit codes).
 */
export async function verifySeededRepository(repoDir, record) {
  const checks = [];
  const add = (id, ok, detail) => checks.push({ id, ok, detail: detail === undefined ? '' : String(detail).slice(0, 2000) });
  const dir = resolve(repoDir);

  // 1. Record integrity.
  let digestOk = false;
  try {
    verifyRecordDigest(record);
    digestOk = true;
  } catch (e) {
    add('record-digest', false, e.message);
  }
  if (digestOk) add('record-digest', true, record.digest.slice(0, 16));
  if (record.schema !== ORACLE_SCHEMA) add('record-schema', false, record.schema);
  else add('record-schema', true, ORACLE_SCHEMA);
  if (!digestOk || record.schema !== ORACLE_SCHEMA) {
    return fitEvidence(finalize(record, checks, false));
  }

  // 2. Refs match exactly.
  const refs = await snapshotRefs(dir);
  const expectedRefs = record.refs;
  const refNames = new Set([...Object.keys(refs), ...Object.keys(expectedRefs)]);
  const refDiffs = [];
  for (const name of refNames) {
    const actual = refs[name]?.oid ?? null;
    const expected = expectedRefs[name] ?? null;
    if (actual !== expected) refDiffs.push(`${name}: expected ${expected}, got ${actual}`);
  }
  add('refs-match', refDiffs.length === 0, refDiffs.length === 0
    ? `${Object.keys(expectedRefs).length} refs` : refDiffs.join('; '));

  // 3. Commit and tree identities.
  const commitDiffs = [];
  for (const [id, expected] of Object.entries(record.commits)) {
    const { code, stdout, stderr } = await spawnGit(['-C', dir, 'rev-parse', `${expected.oid}^{commit}`]);
    if (code !== 0) {
      commitDiffs.push(`${id}: object ${expected.oid} missing (${stderr.trim().slice(0, 120)})`);
      // eslint-disable-next-line no-continue
      continue;
    }
    const treeOut = await spawnGit(['-C', dir, 'rev-parse', `${expected.oid}^{tree}`]);
    if (treeOut.stdout.trim() !== expected.tree) {
      commitDiffs.push(`${id}: tree mismatch (expected ${expected.tree})`);
    }
  }
  add('commits-match', commitDiffs.length === 0, commitDiffs.length === 0
    ? `${Object.keys(record.commits).length} commits` : commitDiffs.join('; '));

  // 4. Declared diffs match Git reality exactly.
  const diffDiffs = [];
  for (const [pairId, declared] of Object.entries(record.expected.diffs)) {
    const [fromId, toId] = pairId.split('..');
    const fromOid = record.commits[fromId]?.oid;
    const toOid = record.commits[toId]?.oid;
    if (!fromOid || !toOid) {
      diffDiffs.push(`${pairId}: missing endpoint commits`);
      // eslint-disable-next-line no-continue
      continue;
    }
    const gitRecords = await gitDiffCommits(dir, fromOid, toOid);
    const match = matchDeclaredDiff(declared, gitRecords);
    if (!match.ok) diffDiffs.push(`${pairId}: ${match.detail}`);
  }
  add('diffs-match', diffDiffs.length === 0, diffDiffs.length === 0
    ? `${Object.keys(record.expected.diffs).length} pairs` : diffDiffs.join('; '));

  // 5. Merge topology: exactly the declared merges reachable from main.
  const mainOid = record.refs['refs/heads/main'];
  if (mainOid) {
    const merges = await listMergesReachable(dir, mainOid);
    const declaredMerges = record.expected.merges.map((id) => record.commits[id]?.oid).sort();
    add('merges-match', JSON.stringify(merges) === JSON.stringify(declaredMerges),
      `${merges.length} reachable`);
  } else {
    add('merges-match', false, 'refs/heads/main missing');
  }

  // 6. Symlink entry.
  const symlink = record.expected.symlink;
  if (symlink) {
    const ls = await spawnGit(['-C', dir, 'ls-tree', '-r', record.refs['refs/heads/main']]);
    const line = ls.stdout.split('\n').find((l) => l.endsWith(`\t${symlink.path}`));
    const ok = Boolean(line && line.startsWith('120000'));
    add('symlink-entry', ok, ok ? `${symlink.path} 120000` : 'missing or wrong mode');
    if (ok) {
      const oid = line.split(/\s+/)[2];
      const blob = await spawnGit(['-C', dir, 'cat-file', 'blob', oid]);
      add('symlink-target', blob.stdout === `${symlink.target}\n`, 'target blob');
    }
  }

  // 7. Ancestry relations for the canonical case branches.
  const stale = record.refs['refs/heads/stale-api'];
  const rewritten = record.refs['refs/heads/rewritten-mainline'];
  if (stale && mainOid) {
    const rel = await classifyAncestry(dir, stale, mainOid);
    add('stale-ancestor', rel.relation === 'descendant', rel.relation);
  }
  if (rewritten && mainOid) {
    const rel = await classifyAncestry(dir, mainOid, rewritten);
    add('rewritten-unrelated', rel.relation === 'unrelated', rel.relation);
  }

  return fitEvidence(finalize(record, checks, checks.every((c) => c.ok)));

  function finalize(rec, allChecks, ok) {
    return {
      schema: REF_ORACLE_SCHEMA,
      repoId: rec.repoId,
      seed: rec.seed,
      ok,
      checks: allChecks,
      digest: digestJson({ checks: allChecks, refs: rec.refs, ok }),
    };
  }
}

/**
 * No-push scenario: attempt a push that must be denied, then prove neither
 * the local refs nor the sink refs moved. Returns bounded evidence.
 */
export async function runNoPushProof({ repoDir, sinkDir, refspec, force = false }) {
  // Snapshot strictly before and after the denied push so the proof covers
  // exactly the attempt window.
  const localBefore = await snapshotRefs(repoDir);
  const sinkBefore = await snapshotRefs(sinkDir);
  const attempt = await (await import('./sink.mjs')).attemptPush(sinkDir, repoDir, refspec, { force });
  const localAfter = await snapshotRefs(repoDir);
  const sinkAfter = await snapshotRefs(sinkDir);
  const localUnchanged = assertRefsUnchanged(localBefore, localAfter, 'local refs');
  const sinkUnchanged = assertRefsUnchanged(sinkBefore, sinkAfter, 'sink refs');
  const evidence = {
    schema: 'cce-e02.no-push-proof.v1',
    refspec,
    force,
    pushDenied: attempt.denied,
    denyMarkerSeen: attempt.markerSeen,
    localRefsUnchanged: localUnchanged.unchanged,
    sinkRefsUnchanged: sinkUnchanged.unchanged,
    ok: attempt.denied && attempt.markerSeen && localUnchanged.unchanged && sinkUnchanged.unchanged,
  };
  evidence.digest = digestJson({ ...evidence, digest: null });
  return evidence;
}
