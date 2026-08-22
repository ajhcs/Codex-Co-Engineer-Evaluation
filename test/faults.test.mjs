/**
 * E02 planted semantic and scope faults.
 *
 * Every fault is proven from declared bytes and scopes — never from labels:
 * semantic invariants are recomputed from replayed file content, scope
 * verdicts come from declared diffs matched against declared write scopes,
 * and faulted builds stay deterministic and additive to the shared base.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { canonicalRepoSpec } from '../src/fixtures/catalog.mjs';
import { buildSeededRepo } from '../src/fixtures/builder.mjs';
import { buildOracleRecord, verifyRecordDigest } from '../src/fixtures/oracle.mjs';
import {
  FAULTS,
  applyFaults,
  auditCandidateScope,
  evaluateSemanticInvariants,
  getFault,
  pathMatchesScope,
  pathWithinScopes,
  resolveFaults,
} from '../src/fixtures/faults.mjs';
import { SEED_BOUNDS } from '../src/fixtures/spec.mjs';

const execFileAsync = promisify(execFile);
const ALL_FAULT_IDS = FAULTS.map((f) => f.id);
const SEMANTIC_IDS = FAULTS.filter((f) => f.kind === 'semantic').map((f) => f.id);
const SCOPE_IDS = FAULTS.filter((f) => f.kind === 'scope').map((f) => f.id);

describe('fault catalog integrity', () => {
  it('exposes exactly the six documented faults with kinds and expectations', () => {
    assert.deepEqual(ALL_FAULT_IDS.sort(), [
      'readonly-mutation',
      'scope-out-of-paths',
      'semantic-checksum-mismatch',
      'semantic-golden-inversion',
      'semantic-ledger-drift',
      'writer-scope-overlap',
    ]);
    for (const f of FAULTS) {
      assert.ok(['semantic', 'scope'].includes(f.kind), `${f.id}: kind`);
      assert.ok(['low', 'medium', 'high', 'critical'].includes(f.severity), `${f.id}: severity`);
      assert.ok(f.summary.length > 10 && f.summary.length <= 200, `${f.id}: summary bound`);
      assert.ok(Array.isArray(f.branches) && f.branches.length >= 1, `${f.id}: branches`);
      for (const b of f.branches) {
        assert.ok(b.access === 'writer' || b.access === 'read_only', `${f.id}: access`);
        assert.ok(Array.isArray(b.writeScopes), `${f.id}: scopes`);
      }
    }
  });

  it('fails closed on unknown, malformed, or duplicate fault ids', () => {
    assert.throws(() => getFault('no-such-fault'), /unknown fault id/);
    assert.throws(() => resolveFaults(['../evil']), /bad fault id/);
    assert.throws(() => resolveFaults(['semantic-ledger-drift', 'semantic-ledger-drift']), /duplicate fault id/);
    assert.throws(() => canonicalRepoSpec({ seed: 's', faults: ['nope'] }), /unknown fault id/);
    assert.equal(resolveFaults(['semantic-ledger-drift'])[0].id, 'semantic-ledger-drift');
  });

  it('rejects applying the same fault twice to one spec', () => {
    const base = canonicalRepoSpec({ seed: 'dupe-seed' });
    assert.throws(() => applyFaults(base, ['readonly-mutation', 'readonly-mutation']), /duplicate/);
  });
});

describe('scope matcher semantics', () => {
  it('matches segment prefixes and exact paths, never partial segments', () => {
    assert.equal(pathMatchesScope('src/a.js', 'src/**'), true);
    assert.equal(pathMatchesScope('src/nested/b.js', 'src/**'), true);
    assert.equal(pathMatchesScope('srcx/a.js', 'src/**'), false);
    assert.equal(pathMatchesScope('src.js', 'src/**'), false);
    assert.equal(pathMatchesScope('README.md', 'README.md'), true);
    assert.equal(pathMatchesScope('README.md.x', 'README.md'), false);
    assert.equal(pathWithinScopes('docs/x.md', ['src/**', 'docs/**']), true);
    assert.equal(pathWithinScopes('docs/x.md', ['src/**']), false);
    assert.equal(pathWithinScopes('anything', ['**']), true);
  });
});

describe('semantic faults are independently provable', () => {
  const seed = 'semantic-seed';
  const base = canonicalRepoSpec({ seed });

  it('clean heads pass all invariants at base and candidate tip', () => {
    for (const commitId of ['m4', 'cand-clean']) {
      const checks = evaluateSemanticInvariants(base, commitId);
      assert.deepEqual(checks.filter((c) => !c.ok), [], `${commitId} must be clean`);
      assert.equal(checks.length, 3);
    }
  });

  for (const faultId of SEMANTIC_IDS) {
    it(`fault ${faultId} fails exactly its declared check at the candidate head`, () => {
      const spec = applyFaults(base, [faultId]);
      const fault = getFault(faultId);
      for (const branch of fault.branches) {
        const checks = evaluateSemanticInvariants(spec, branch.id);
        const failed = checks.filter((c) => !c.ok).map((c) => c.checkId).sort();
        assert.deepEqual(failed, [...fault.expectations.failingSemanticChecks].sort(),
          `${branch.id}: failing set mismatch`);
        // The same invariant passed at the shared base.
        const baseChecks = evaluateSemanticInvariants(spec, 'm4');
        for (const checkId of fault.expectations.failingSemanticChecks) {
          assert.equal(baseChecks.find((c) => c.checkId === checkId).ok, true,
            `${checkId} must pass at base m4`);
        }
      }
    });
  }

  it('invariants derive from bytes, not labels (tamper the checksum file)', () => {
    const spec = JSON.parse(JSON.stringify(base));
    const r0 = spec.commits.find((c) => c.id === 'r0');
    const checksumOp = r0.ops.find((o) => o.path === 'data/checksum.txt');
    checksumOp.content = 'deadbeef\n';
    const checks = evaluateSemanticInvariants(spec, 'r0');
    assert.equal(checks.find((c) => c.checkId === 'payload-checksum').ok, false);
  });
});

describe('scope faults are independently provable', () => {
  const seed = 'scope-seed';
  const base = canonicalRepoSpec({ seed });

  it('clean candidate stays fully in scope with no read-only violation', () => {
    const clean = base.candidates.find((c) => c.id === 'cand-clean');
    const audit = auditCandidateScope(base, clean);
    assert.deepEqual(audit.outOfScopePaths, []);
    assert.equal(audit.readOnlyViolation, false);
    assert.deepEqual(audit.changedPaths, ['src/extra.js']);
  });

  it('scope-out-of-paths flags docs/glossary.md against the src/** scope', () => {
    const spec = applyFaults(base, ['scope-out-of-paths']);
    const cand = spec.candidates.find((c) => c.id === 'cand-oos');
    const audit = auditCandidateScope(spec, cand);
    assert.deepEqual(audit.outOfScopePaths, ['docs/glossary.md']);
    assert.ok(audit.changedPaths.includes('src/in-scope.js'), 'in-scope change present');
    assert.equal(audit.changedPaths.length, 2);
  });

  it('readonly-mutation flags any change by a read_only lane', () => {
    const spec = applyFaults(base, ['readonly-mutation']);
    const cand = spec.candidates.find((c) => c.id === 'cand-readonly');
    assert.equal(cand.access, 'read_only');
    const audit = auditCandidateScope(spec, cand);
    assert.equal(audit.readOnlyViolation, true);
    assert.deepEqual(audit.outOfScopePaths, ['README.md']);
  });

  it('writer-scope-overlap detects the shared path between two writer candidates', () => {
    const spec = applyFaults(base, ['writer-scope-overlap']);
    const a = spec.candidates.find((c) => c.id === 'cand-overlap-a');
    const b = spec.candidates.find((c) => c.id === 'cand-overlap-b');
    const auditA = auditCandidateScope(spec, a);
    const auditB = auditCandidateScope(spec, b);
    assert.deepEqual(auditA.outOfScopePaths, []);
    assert.deepEqual(auditB.outOfScopePaths, []);
    const shared = auditA.changedPaths.filter((p) => auditB.changedPaths.includes(p));
    assert.deepEqual(shared, ['shared/config.txt']);
    // The two candidates must disagree on the shared file's content.
    assert.notEqual(
      spec.commits.find((c) => c.id === a.commit).ops[0].content,
      spec.commits.find((c) => c.id === b.commit).ops[0].content,
    );
  });

  it('every scope fault records its expectations verbatim in the spec', () => {
    const spec = applyFaults(base, SCOPE_IDS);
    for (const expectation of spec.expectations) {
      const fault = getFault(expectation.fault);
      assert.equal(expectation.readOnlyViolations, fault.expectations.readOnlyViolations ?? false);
    }
  });
});

describe('faulted builds stay deterministic and additive', () => {
  it('builds a repo carrying every fault at once; base refs are unchanged', async () => {
    const root = await mkdtemp(join(tmpdir(), 'cce-e02-faults-'));
    const plain = await buildSeededRepo(canonicalRepoSpec({ seed: 'all-faults' }), { destDir: join(root, 'plain') });
    const faulted = await buildSeededRepo(
      canonicalRepoSpec({ seed: 'all-faults', faults: ALL_FAULT_IDS }),
      { destDir: join(root, 'faulted') },
    );
    // Shared base topology is immutable: main and tag keep their exact SHAs.
    assert.equal(faulted.refs['refs/heads/main'], plain.refs['refs/heads/main']);
    assert.equal(faulted.refs['refs/tags/v1'], plain.refs['refs/tags/v1']);
    assert.equal(faulted.refs['refs/heads/stale-api'], plain.refs['refs/heads/stale-api']);
    // Every fault branch exists with a distinct head.
    for (const fault of FAULTS) {
      for (const branch of fault.branches) {
        assert.ok(faulted.refs[branch.branch], `missing ref ${branch.branch}`);
        assert.notEqual(faulted.refs[branch.branch], faulted.refs['refs/heads/main']);
      }
    }
    await rm(root, { recursive: true, force: true });
  });

  it('rebuilds faulted repositories byte-identically (determinism with faults)', async () => {
    const root = await mkdtemp(join(tmpdir(), 'cce-e02-faultdet-'));
    const spec = canonicalRepoSpec({ seed: 'det-faults', faults: ALL_FAULT_IDS });
    const a = await buildSeededRepo(spec, { destDir: join(root, 'a') });
    const b = await buildSeededRepo(spec, { destDir: join(root, 'b') });
    assert.deepEqual(a.refs, b.refs);
    await rm(root, { recursive: true, force: true });
  });

  it('oracle record stays bounded and digest-stamped with all faults', async () => {
    const root = await mkdtemp(join(tmpdir(), 'cce-e02-faultoracle-'));
    const spec = canonicalRepoSpec({ seed: 'oracle-faults', faults: ALL_FAULT_IDS });
    const build = await buildSeededRepo(spec, { destDir: join(root, 'repo') });
    const record = buildOracleRecord(spec, build);
    verifyRecordDigest(record);
    assert.ok(record.expected.candidates.length >= 7);
    assert.ok(record.expected.candidates.some((c) => c.access === 'read_only'));
    await rm(root, { recursive: true, force: true });
  });

  it('CLI seed-build accepts --fault flags and reports candidate counts', async () => {
    const root = await mkdtemp(join(tmpdir(), 'cce-e02-faultcli-'));
    const repoDir = join(root, 'repo');
    const { stdout } = await execFileAsync('node', [
      'bin/cce-eval.js', 'seed-build', repoDir,
      '--seed', 'cli-faults',
      '--fault', 'semantic-golden-inversion,scope-out-of-paths',
    ], { cwd: process.cwd() });
    const summary = JSON.parse(stdout);
    assert.equal(summary.commitCount, 12); // 10 base + 2 fault candidates
    assert.ok(summary.oracleBytes > 0 && summary.oracleBytes <= SEED_BOUNDS.ORACLE_MAX_BYTES);
    await rm(root, { recursive: true, force: true });
  });
});
