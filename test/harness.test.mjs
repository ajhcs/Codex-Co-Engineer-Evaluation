import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, readFile, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { existsSync, readFileSync } from 'node:fs';
import { sha256File } from '../src/harness/provenance.mjs';
import { verifyFixtureProvenance } from '../src/harness/provenance.mjs';
import { assertNoInternalImport } from '../src/harness/blackbox.mjs';

const execFileAsync = promisify(execFile);

function makeManifest(extra = {}) {
  return {
    schemaVersion: "1.0.0",
    campaignId: "harness-test-01",
    createdAt: "2026-08-21T00:00:00.000Z",
    harnessVersion: "3.3.0",
    product: { tarballSha256: "a".repeat(64) },
    fixtures: [{ path: "hello/input.txt", sha256: "9fb4c05f609e894e051de970696b14dd79da1cf78b33ffd5ca1d42b41c291e3c", commit: "0".repeat(40), bytes: 22 }],
    cases: [{ id: "case-1", fixture: "hello/input.txt", prompt: "hello" }],
    ...extra
  };
}

describe('provenance', () => {
  it('verifies fixture sha256 and fails on tamper', async () => {
    const root = await mkdtemp(join(tmpdir(), 'prov-test-'));
    const fixturePath = join(root, 'hello');
    await mkdir(fixturePath, { recursive: true });
    await writeFile(join(fixturePath, 'input.txt'), 'Hello fixture content\n');
    const fixtures = [{ path: "hello/input.txt", sha256: "9fb4c05f609e894e051de970696b14dd79da1cf78b33ffd5ca1d42b41c291e3c", commit: "0".repeat(40) }];
    await verifyFixtureProvenance(fixtures, { fixturesRoot: root });
    // tamper
    await writeFile(join(fixturePath, 'input.txt'), 'tampered\n');
    await assert.rejects(async () => {
      await verifyFixtureProvenance(fixtures, { fixturesRoot: root });
    }, /sha256 mismatch/);
    await rm(root, { recursive: true, force: true });
  });

  it('rejects unsafe fixture path in provenance', async () => {
    const root = await mkdtemp(join(tmpdir(), 'prov-unsafe-'));
    await writeFile(join(root, 'a.txt'), 'hi');
    const fixtures = [{ path: "../etc/passwd", sha256: "a".repeat(64), commit: "0".repeat(40) }];
    await assert.rejects(async () => {
      await verifyFixtureProvenance(fixtures, { fixturesRoot: root });
    }, /unsafe path/);
    await rm(root, { recursive: true, force: true });
  });
});

describe('harness black-box guard', () => {
  it('cannot resolve product-internal imports (grep guard)', () => {
    const harnessSource = readFileSync('src/harness/blackbox.mjs', 'utf8');
    // must not contain direct import of product internals
    assert.doesNotMatch(harnessSource, /from\s+['"].*codex-co-engineer\/src\//);
    assert.doesNotMatch(harnessSource, /require\(['"].*codex-co-engineer/);
    // must use only public entry via execFile npm/node
    assert.match(harnessSource, /execFile.*npm/);
    assert.match(harnessSource, /execFile.*node/);
  });

  it('assertNoInternalImport blocks internal specifiers', () => {
    assert.throws(() => assertNoInternalImport('codex-co-engineer/src/internal/foo'), /internal import disallowed/);
    assert.throws(() => assertNoInternalImport('some-pkg/private/bar'), /internal import disallowed/);
    assert.doesNotThrow(() => assertNoInternalImport('codex-co-engineer'));
    assert.doesNotThrow(() => assertNoInternalImport('@scope/pkg'));
  });

  it('produces bounded redact-safe output', async () => {
    const { runCampaign } = await import('../src/harness/blackbox.mjs');
    // Build a minimal tarball for this test
    const td = await mkdtemp(join(tmpdir(), 'bb-prod-'));
    await writeFile(join(td, 'package.json'), JSON.stringify({ name: "codex-co-engineer", version: "3.3.0", bin: { "codex-co-engineer": "./bin/cli.js" } }, null, 2));
    await mkdir(join(td, 'bin'), { recursive: true });
    await writeFile(join(td, 'bin/cli.js'), '#!/usr/bin/env node\nconsole.log("codex-co-engineer mock v3.3.0 --help");\n', { mode: 0o755 });
    const { stdout } = await execFileAsync('npm', ['pack', '--silent'], { cwd: td });
    const tgzName = stdout.trim().split('\n').pop();
    const tgzPath = join(td, tgzName);
    const sha = await sha256File(tgzPath);

    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-fix-'));
    await mkdir(join(fixtureRoot, 'hello'), { recursive: true });
    await writeFile(join(fixtureRoot, 'hello/input.txt'), 'Hello fixture content\n');
    const fixtureHash = await sha256File(join(fixtureRoot, 'hello/input.txt'));

    const manifest = {
      schemaVersion: "1.0.0",
      campaignId: "bb-run-01",
      createdAt: "2026-08-21T00:00:00.000Z",
      harnessVersion: "3.3.0",
      product: { tarballSha256: sha, version: "3.3.0" },
      fixtures: [{ path: "hello/input.txt", sha256: fixtureHash, commit: "0".repeat(40), bytes: 22 }],
      cases: [{ id: "case-1", fixture: "hello/input.txt", prompt: "hello prompt" }]
    };
    const summary = await runCampaign(manifest, { tarballPath: tgzPath, fixturesRoot: fixtureRoot });
    assert.equal(summary.campaignId, "bb-run-01");
    assert.equal(summary.totalCases, 1);
    // boundedOutput capped
    for (const r of summary.results) {
      assert.ok(r.boundedOutput.length <= 4096 + 100);
      assert.ok(!r.boundedOutput.includes('-----BEGIN'), 'should not leak pem');
    }
    assert.ok(JSON.stringify(summary).length <= 256*1024);
    await rm(td, { recursive: true, force: true });
    await rm(fixtureRoot, { recursive: true, force: true });
  });

  it('fails product sha mismatch provenance', async () => {
    const { runCampaign } = await import('../src/harness/blackbox.mjs');
    const td = await mkdtemp(join(tmpdir(), 'bb-prod2-'));
    await writeFile(join(td, 'package.json'), JSON.stringify({ name: "codex-co-engineer", version: "3.3.0", bin: { "codex-co-engineer": "./bin/cli.js" } }, null, 2));
    await mkdir(join(td, 'bin'), { recursive: true });
    await writeFile(join(td, 'bin/cli.js'), '#!/usr/bin/env node\nconsole.log("hi");\n');
    const { stdout } = await execFileAsync('npm', ['pack', '--silent'], { cwd: td });
    const tgzPath = join(td, stdout.trim().split('\n').pop());
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-fix2-'));
    await mkdir(join(fixtureRoot, 'hello'), { recursive: true });
    await writeFile(join(fixtureRoot, 'hello/input.txt'), 'Hello fixture content\n');
    const fixtureHash = await sha256File(join(fixtureRoot, 'hello/input.txt'));
    const manifest = {
      schemaVersion: "1.0.0",
      campaignId: "bb-mismatch-01",
      createdAt: "2026-08-21T00:00:00.000Z",
      harnessVersion: "3.3.0",
      product: { tarballSha256: "0".repeat(64), version: "3.3.0" },
      fixtures: [{ path: "hello/input.txt", sha256: fixtureHash, commit: "0".repeat(40) }],
      cases: [{ id: "case-1", fixture: "hello/input.txt", prompt: "hello" }]
    };
    await assert.rejects(async () => {
      await runCampaign(manifest, { tarballPath: tgzPath, fixturesRoot: fixtureRoot });
    }, /product tarball SHA-256 mismatch/);
    await rm(td, { recursive: true, force: true });
    await rm(fixtureRoot, { recursive: true, force: true });
  });
});

describe('unsafe path rejection in schema', () => {
  it('rejects cases referencing ../', async () => {
    const { validateManifest } = await import('../src/manifest/schema.mjs');
    const m = {
      schemaVersion: "1.0.0",
      campaignId: "unsafe-path-01",
      createdAt: "2026-08-21T00:00:00.000Z",
      harnessVersion: "3.3.0",
      product: { tarballSha256: "a".repeat(64) },
      fixtures: [{ path: "hello/input.txt", sha256: "b".repeat(64), commit: "c".repeat(40) }],
      cases: [{ id: "case-1", fixture: "../../etc/passwd", prompt: "hi" }]
    };
    const r = validateManifest(m);
    assert.equal(r.ok, false);
  });
});
