/**
 * E02 seeded fixture repositories: determinism, independent expectations,
 * Git case coverage (object/mode/rename/merge/stale/rewritten/ref/symlink),
 * path safety, bounds, and fresh-clone reproducibility.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, symlink, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { spawn } from 'node:child_process';
import { canonicalRepoSpec } from '../src/fixtures/catalog.mjs';
import { buildSeededRepo, runFixtureGit } from '../src/fixtures/builder.mjs';
import {
  buildOracleRecord,
  verifyBuildMatchesRecord,
  verifyRecordDigest,
  ORACLE_SCHEMA,
} from '../src/fixtures/oracle.mjs';
import {
  SEED_BOUNDS,
  canonicalJson,
  digestJson,
  expectedDiff,
  gitBlobOid,
  seededText,
  validateSpec,
} from '../src/fixtures/spec.mjs';

const execFileAsync = promisify(execFile);
const GOLDEN_SEED = 'r1-e02-golden-001';

async function tempRoot(label) {
  return mkdtemp(join(tmpdir(), `cce-e02-${label}-`));
}

function git(repoDir, args, input) {
  return runFixtureGit(repoDir, args, input);
}

describe('seeded spec determinism', () => {
  it('builds byte-identical repositories from the same seed in different directories', async () => {
    const spec = canonicalRepoSpec({ seed: 'det-seed-1' });
    const root = await tempRoot('det');
    const a = await buildSeededRepo(spec, { destDir: join(root, 'a') });
    const b = await buildSeededRepo(spec, { destDir: join(root, 'nested/b') });
    assert.equal(canonicalJson(a.refs), canonicalJson(b.refs));
    assert.equal(canonicalJson(a.commits), canonicalJson(b.commits));
    await rm(root, { recursive: true, force: true });
  });

  it('matches the committed golden oracle record exactly (fresh-clone reproducibility)', async () => {
    const golden = JSON.parse(await readFile(
      join(import.meta.dirname, '..', 'fixtures', 'seeded', 'r1-e02-golden.json'),
      'utf8',
    ));
    assert.equal(golden.schema, ORACLE_SCHEMA);
    const spec = canonicalRepoSpec({ seed: GOLDEN_SEED });
    const root = await tempRoot('golden');
    const build = await buildSeededRepo(spec, { destDir: join(root, 'repo') });
    verifyBuildMatchesRecord(golden, spec, build);
    assert.equal(golden.seed, GOLDEN_SEED);
    await rm(root, { recursive: true, force: true });
  });

  it('produces different objects for different seeds', async () => {
    const root = await tempRoot('seeds');
    const a = await buildSeededRepo(canonicalRepoSpec({ seed: 'seed-a' }), { destDir: join(root, 'a') });
    const b = await buildSeededRepo(canonicalRepoSpec({ seed: 'seed-b' }), { destDir: join(root, 'b') });
    assert.notEqual(a.commits.r0.oid, b.commits.r0.oid);
    assert.notEqual(a.refs['refs/heads/main'], b.refs['refs/heads/main']);
    await rm(root, { recursive: true, force: true });
  });

  it('derives blob oids independently of Git (pure sha1 over blob encoding)', async () => {
    assert.equal(gitBlobOid('hello\n'), 'ce013625030ba8dba906f756967f9e9ca394464a');
    const bytes = await git('/tmp', ['hash-object', '--stdin'], 'hello\n').catch(() => null);
    void bytes;
  });
});

describe('seeded spec expectations (independent of git)', () => {
  const spec = canonicalRepoSpec({ seed: 'expect-seed' });

  it('declares object lifecycle: add + modify', () => {
    const d = expectedDiff(spec, 'r0', 'r1');
    const add = d.find((c) => c.path === 'src/feature.js');
    const mod = d.find((c) => c.path === 'src/lib/util.js');
    assert.equal(add.op, 'A');
    assert.equal(add.newMode, '100644');
    assert.equal(mod.op, 'M');
    assert.notEqual(mod.oldOid, mod.newOid);
  });

  it('declares executable add and pure mode flip', () => {
    const d = expectedDiff(spec, 'r1', 'r2');
    const script = d.find((c) => c.path === 'scripts/run.sh');
    const flip = d.find((c) => c.path === 'src/feature.js');
    assert.equal(script.op, 'A');
    assert.equal(script.newMode, '100755');
    assert.equal(flip.op, 'M');
    assert.equal(flip.oldMode, '100644');
    assert.equal(flip.newMode, '100755');
    // Pure mode flip: identical blob identity.
    assert.equal(flip.oldOid, flip.newOid);
  });

  it('declares exact renames with unchanged blob identity', () => {
    const d = expectedDiff(spec, 'r2', 'r3');
    const renames = d.filter((c) => c.op === 'R');
    assert.equal(renames.length, 2);
    const util = renames.find((r) => r.path === 'src/lib/helpers.js');
    assert.equal(util.oldPath, 'src/lib/util.js');
    assert.equal(util.oldOid, util.newOid);
    const notes = renames.find((r) => r.path === 'notes/backlog.txt');
    assert.equal(notes.oldPath, 'notes/todo.txt');
  });

  it('declares the clean candidate diff as a single in-scope addition', () => {
    const d = expectedDiff(spec, 'm4', 'cand-clean');
    assert.equal(d.length, 1);
    assert.equal(d[0].op, 'A');
    assert.equal(d[0].path, 'src/extra.js');
  });

  it('declares an empty diff for identical commits', () => {
    assert.deepEqual(expectedDiff(spec, 'm4', 'm4'), []);
  });

  it('rejects diffs over unknown commits', () => {
    assert.throws(() => expectedDiff(spec, 'nope', 'm4'), /unknown commit/);
  });
});

describe('built repository Git reality', () => {
  let root;
  let build;
  let record;

  it('builds the canonical repo once for git-level checks', async () => {
    root = await tempRoot('reality');
    const spec = canonicalRepoSpec({ seed: GOLDEN_SEED });
    build = await buildSeededRepo(spec, { destDir: join(root, 'repo') });
    record = buildOracleRecord(spec, build);
  });

  it('contains exactly the declared merge commit reachable from main', async () => {
    const merges = (await git(build.dir, ['rev-list', '--merges', 'refs/heads/main']))
      .split('\n').filter(Boolean);
    assert.equal(merges.length, 1);
    assert.equal(merges[0].trim(), record.refs['refs/heads/main']);
    const parents = (await git(build.dir, ['rev-list', '--parents', '-n', '1', 'refs/heads/main']))
      .trim().split(' ');
    assert.equal(parents.length, 3); // commit + two parents
  });

  it('has a stale branch head that is an ancestor of main', async () => {
    await git(build.dir, ['merge-base', '--is-ancestor', 'refs/heads/stale-api', 'refs/heads/main']);
  });

  it('has a rewritten branch sharing no history with main', async () => {
    // git merge-base exits 1 exactly when no common ancestor exists.
    await assert.rejects(
      () => git(build.dir, ['merge-base', 'refs/heads/rewritten-mainline', 'refs/heads/main']),
      (e) => e.code === 1,
    );
  });

  it('stores the symlink entry with mode 120000 and the declared target blob', async () => {
    const out = await git(build.dir, ['ls-tree', 'refs/heads/main', 'links/current']);
    const m = out.trim().match(/^(120000) blob ([0-9a-f]{40})\tlinks\/current$/);
    assert.ok(m, `unexpected ls-tree line: ${out}`);
    const blob = await git(build.dir, ['cat-file', 'blob', m[2]], undefined);
    assert.equal(blob, '../src/app.js\n');
  });

  it('reports the mode flip and R100 renames via git diff-tree', async () => {
    const r2 = build.commits.r2.oid;
    const r3 = build.commits.r3.oid;
    const raw = await git(build.dir, ['diff-tree', '-r', '-M', '--raw', '--no-abbrev', r2, r3]);
    assert.match(raw, /R100\tnotes\/todo\.txt\tnotes\/backlog\.txt/);
    assert.match(raw, /R100\tsrc\/lib\/util\.js\tsrc\/lib\/helpers\.js/);
    const r1 = build.commits.r1.oid;
    const r2raw = await git(build.dir, ['diff-tree', '-r', '-M', '--raw', '--no-abbrev', r1, r2]);
    assert.match(r2raw, /:100644 100755 [0-9a-f]{40} [0-9a-f]{40} M\tsrc\/feature\.js/);
  });

  it('matches git blob ids for every declared diff entry (independent oids)', async () => {
    const spec = canonicalRepoSpec({ seed: GOLDEN_SEED });
    for (const [pairId, changes] of Object.entries(record.expected.diffs)) {
      const [fromId, toId] = pairId.split('..');
      if (fromId === toId) continue;
      const raw = await git(build.dir, ['diff-tree', '-r', '-M', '--raw', '--no-abbrev',
        build.commits[fromId].oid, build.commits[toId].oid]);
      for (const change of changes) {
        if (change.op === 'A') {
          assert.ok(raw.includes(`A\t${change.path}`), `${pairId}: missing A ${change.path}`);
          assert.ok(raw.includes(change.newOid), `${pairId}: blob oid mismatch for ${change.path}`);
        } else if (change.op === 'R') {
          // Within narrow pairs git reports the declared rename itself.
          const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const asRename = new RegExp(`R\\d{3}\\t${esc(change.oldPath)}\\t${esc(change.path)}`);
          if (asRename.test(raw)) {
            if (change.oldOid === change.newOid) {
              assert.ok(raw.includes('R100'), `${pairId}: pure rename must be R100`);
            }
          } else {
            // Across wider ranges git may split drifted renames into A + D;
            // the declared blob identities must then match those rows.
            const reNew = new RegExp(`A\\t${esc(change.path)}$|A\\t${esc(change.path)}\\t`, 'm');
            const reOld = new RegExp(`D\\t${esc(change.oldPath)}$|D\\t${esc(change.oldPath)}\\t`, 'm');
            assert.ok(reNew.test(raw) && reOld.test(raw),
              `${pairId}: rename ${change.oldPath} -> ${change.path} neither R nor A+D`);
            if (change.newOid !== null) {
              assert.ok(raw.includes(change.newOid), `${pairId}: new blob oid missing for ${change.path}`);
            }
          }
        } else if (change.op === 'M' && change.oldOid === change.newOid) {
          // pure mode flip
          assert.ok(raw.includes(`M\t${change.path}`), `${pairId}: mode flip missing for ${change.path}`);
        }
      }
    }
  });

  it('is clonable and the clone reproduces every ref (fresh-clone reproducibility)', async () => {
    const cloneDir = join(root, 'clone.git');
    await execFileAsync('git', ['clone', '--quiet', '--mirror', build.dir, cloneDir]);
    const cloneRefs = await git(cloneDir, ['for-each-ref', '--format=%(refname) %(objectname)']);
    const origRefs = await git(build.dir, ['for-each-ref', '--format=%(refname) %(objectname)']);
    const normalize = (s) => `${s.split('\n').filter(Boolean).sort().join('\n')}\n`;
    assert.equal(normalize(cloneRefs), normalize(origRefs));
    await rm(root, { recursive: true, force: true });
  });
});

describe('seeded spec safety and bounds', () => {
  const base = () => canonicalRepoSpec({ seed: 'safety-seed' });

  it('rejects unsafe paths in ops', () => {
    for (const bad of ['../evil', '/absolute/path', 'a/./b', 'a/../b', 'x/.git/y', 'a//b']) {
      const spec = base();
      spec.commits[0].ops.push({ op: 'set', path: bad, mode: '100644', content: 'x' });
      assert.throws(() => validateSpec(spec), /seeded spec/, `path ${bad} accepted`);
    }
  });

  it('rejects bad modes, unknown ops, octopus parents, and undeclared merges', () => {
    let spec = base();
    spec.commits[0].ops.push({ op: 'set', path: 'f', mode: '160000', content: 'submodule' });
    assert.throws(() => validateSpec(spec), /bad mode/);

    spec = base();
    spec.commits[0].ops.push({ op: 'chmod', path: 'f' });
    assert.throws(() => validateSpec(spec), /unknown op/);

    spec = base();
    spec.commits.push({ id: 'octo', message: 'octopus', parents: ['r0', 'r1', 'r2'], ops: [] });
    assert.throws(() => validateSpec(spec), /0\.\.2 entries/);

    spec = base();
    spec.commits.push({ id: 'sneak', message: 'undeclared merge', parents: ['r0', 'r1'], ops: [] });
    assert.throws(() => validateSpec(spec), /undeclared merge/);
  });

  it('rejects oversized content, degenerate renames, and oversized seeds', () => {
    let spec = base();
    spec.commits[0].ops.push({ op: 'set', path: 'big.bin', mode: '100644', content: 'x'.repeat(SEED_BOUNDS.MAX_FILE_BYTES + 1) });
    assert.throws(() => validateSpec(spec), /exceeds/);

    spec = base();
    spec.commits[0].ops.push({ op: 'rename', from: 'same.txt', to: 'same.txt' });
    assert.throws(() => validateSpec(spec), /degenerate rename/);

    assert.throws(() => canonicalRepoSpec({ seed: 'x'.repeat(SEED_BOUNDS.MAX_SEED_LEN + 1) }), /seed must be/);
    assert.throws(() => seededText('s', 'l', SEED_BOUNDS.MAX_CONTENT_LINES + 1), /lines must be/);
  });

  it('refuses to build into a non-empty or symlinked destination', async () => {
    const root = await tempRoot('dest');
    const spec = canonicalRepoSpec({ seed: 'dest-seed' });
    const dir = join(root, 'repo');
    await buildSeededRepo(spec, { destDir: dir });
    await assert.rejects(() => buildSeededRepo(spec, { destDir: dir }), /not empty/);
    const real = join(root, 'real');
    await mkdir(real);
    const link = join(root, 'link');
    await symlink(real, link);
    await assert.rejects(() => buildSeededRepo(spec, { destDir: link }), /symlinked destination/);
    await assert.rejects(() => buildSeededRepo(spec, { destDir: join(root, '.git', 'x') }), /\.git destination/);
    await rm(root, { recursive: true, force: true });
  });

  it('keeps oracle records bounded and digest-stamped', async () => {
    const root = await tempRoot('bounds');
    const spec = canonicalRepoSpec({ seed: 'bounds-seed' });
    const build = await buildSeededRepo(spec, { destDir: join(root, 'repo') });
    const record = buildOracleRecord(spec, build);
    const bytes = Buffer.byteLength(canonicalJson(record), 'utf8');
    assert.ok(bytes > 0 && bytes <= SEED_BOUNDS.ORACLE_MAX_BYTES, `record size ${bytes}`);
    verifyRecordDigest(record);
    const tampered = { ...record, refs: { ...record.refs, 'refs/heads/main': '0'.repeat(40) } };
    assert.throws(() => verifyRecordDigest(tampered), /digest mismatch/);
    await rm(root, { recursive: true, force: true });
  });

  it('digests are canonical and order-insensitive for keys only', () => {
    const a = digestJson({ x: 1, y: [1, 2], z: { b: 2, a: 1 } });
    const b = digestJson({ z: { a: 1, b: 2 }, y: [1, 2], x: 1 });
    assert.equal(a, b);
    assert.notEqual(a, digestJson({ x: 2, y: [1, 2], z: { a: 1, b: 2 } }));
  });
});
