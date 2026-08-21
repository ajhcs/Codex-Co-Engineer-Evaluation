import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { access, mkdtemp, readFile, writeFile, mkdir, rm, symlink, readdir, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFileSync } from 'node:fs';
import { sha256File, sha256Bytes, verifyFixtureProvenance, resolveContainedFixturePath } from '../src/harness/provenance.mjs';
import { parseNpmPackJson, npmPackToFile } from '../src/harness/npm-pack.mjs';
import {
  assertNoInternalImport,
  fitSummaryToByteLimit,
  remainingCaseBudgetMs,
  resolveCaseTimeoutMs,
  runCampaign,
} from '../src/harness/blackbox.mjs';
import { generateEd25519KeyPair, signManifest } from '../src/manifest/signing.mjs';

const execFileAsync = promisify(execFile);
const ZERO_COMMIT = '0'.repeat(40);
const NPM_CACHE_ENV = {
  ...process.env,
  NPM_CONFIG_CACHE: process.env.NPM_CONFIG_CACHE || '/tmp/codex-r1-e01-repair-npm-cache',
};

async function packMockProduct(td, options = {}) {
  const pkg = {
    name: 'codex-co-engineer',
    version: '3.3.0',
    bin: { 'codex-co-engineer': './bin/cli.js' },
  };
  if (options.dependencies) pkg.dependencies = options.dependencies;
  await writeFile(
    join(td, 'package.json'),
    JSON.stringify(pkg, null, 2),
  );
  await mkdir(join(td, 'bin'), { recursive: true });
  const output = String(options.output ?? 'codex-co-engineer mock v3.3.0 --help\n');
  const exit = options.exitCode === undefined ? '' : `process.exitCode = ${Number(options.exitCode)};`;
  const emit = `process.stdout.write(${JSON.stringify(output)}); ${exit}`;
  const body = options.body ?? (options.delayMs
    ? `setTimeout(() => { ${emit} }, ${Number(options.delayMs)});`
    : emit);
  await writeFile(join(td, 'bin/cli.js'), `#!/usr/bin/env node\n${body}\n`, { mode: 0o755 });
  return npmPackToFile(td, { env: NPM_CACHE_ENV });
}

async function makeCampaignManifest(tgzPath, fixtureRoot, options = {}) {
  await mkdir(join(fixtureRoot, 'hello'), { recursive: true });
  await writeFile(join(fixtureRoot, 'hello/input.txt'), 'Hello fixture content\n');
  const fixtureHash = await sha256File(join(fixtureRoot, 'hello/input.txt'));
  const manifest = {
    schemaVersion: '1.0.0',
    campaignId: options.campaignId || 'bb-helper-01',
    createdAt: '2026-08-21T00:00:00.000Z',
    harnessVersion: '3.3.0',
    product: { tarballSha256: await sha256File(tgzPath), version: '3.3.0' },
    fixtures: [{ path: 'hello/input.txt', sha256: fixtureHash, commit: ZERO_COMMIT, bytes: 22 }],
    cases: options.cases || [{ id: 'case-1', fixture: 'hello/input.txt', prompt: 'hello prompt' }],
  };
  if (options.limits) manifest.limits = options.limits;
  return manifest;
}

async function initGitRepo(root) {
  await execFileAsync('git', ['init'], { cwd: root });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: root });
  await execFileAsync('git', ['config', 'user.name', 'Test'], { cwd: root });
}

describe('npm pack --json', () => {
  it('parses deterministic filename and rejects absent/ambiguous', () => {
    assert.equal(parseNpmPackJson('[{"filename":"pkg-1.0.0.tgz"}]'), 'pkg-1.0.0.tgz');
    assert.throws(() => parseNpmPackJson('[]'), /absent filename/);
    assert.throws(() => parseNpmPackJson('[{"filename":"a.tgz"},{"filename":"b.tgz"}]'), /ambiguous filename/);
    assert.throws(() => parseNpmPackJson('[{"id":"x"}]'), /absent filename/);
    for (const filename of ['.', '..', '../x.tgz', 'x/package.tgz', '.hidden.tgz', 'package.tar.gz']) {
      assert.throws(() => parseNpmPackJson(JSON.stringify([{ filename }])), /unsafe filename/);
    }
    assert.throws(
      () => parseNpmPackJson(JSON.stringify([{ filename: `${'a'.repeat(249)}.tgz` }])),
      /unsafe filename/,
    );
    assert.equal(
      parseNpmPackJson('[{"filename":"~scope-package-1.0.0.tgz"}]'),
      '~scope-package-1.0.0.tgz',
    );
  });

  it('builds one cross-version deterministic mock artifact matching the manifest', async () => {
    const root = await mkdtemp(join(tmpdir(), 'mock-artifact-'));
    try {
      const left = join(root, 'left.tgz');
      const right = join(root, 'right.tgz');
      await execFileAsync('node', ['scripts/make-mock-product.mjs', left], { cwd: process.cwd() });
      await execFileAsync('node', ['scripts/make-mock-product.mjs', right], { cwd: process.cwd() });
      assert.deepEqual(await readFile(left), await readFile(right));
      const manifest = JSON.parse(await readFile('fixtures/manifest.json', 'utf8'));
      assert.equal(await sha256File(left), manifest.product.tarballSha256);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('provenance', () => {
  it('verifies fixture sha256 and fails on tamper', async () => {
    const root = await mkdtemp(join(tmpdir(), 'prov-test-'));
    try {
      const fixturePath = join(root, 'hello');
      await mkdir(fixturePath, { recursive: true });
      await writeFile(join(fixturePath, 'input.txt'), 'Hello fixture content\n');
      const fixtures = [{ path: 'hello/input.txt', sha256: '9fb4c05f609e894e051de970696b14dd79da1cf78b33ffd5ca1d42b41c291e3c', commit: ZERO_COMMIT }];
      await verifyFixtureProvenance(fixtures, { fixturesRoot: root });
      await assert.rejects(
        verifyFixtureProvenance(fixtures, { fixturesRoot: root, maxTotalBytes: 1 }),
        /total fixture bytes exceed 1/,
      );
      await writeFile(join(fixturePath, 'input.txt'), 'tampered\n');
      await assert.rejects(async () => {
        await verifyFixtureProvenance(fixtures, { fixturesRoot: root });
      }, /sha256 mismatch/);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('rejects unsafe fixture path in provenance', async () => {
    const root = await mkdtemp(join(tmpdir(), 'prov-unsafe-'));
    try {
      await writeFile(join(root, 'a.txt'), 'hi');
      const fixtures = [{ path: '../etc/passwd', sha256: 'a'.repeat(64), commit: ZERO_COMMIT }];
      await assert.rejects(async () => {
        await verifyFixtureProvenance(fixtures, { fixturesRoot: root });
      }, /unsafe path/);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('rejects symlink fixture escape', async () => {
    const root = await mkdtemp(join(tmpdir(), 'prov-symlink-'));
    const outside = await mkdtemp(join(tmpdir(), 'prov-outside-'));
    try {
      await writeFile(join(outside, 'secret.txt'), 'secret-data\n');
      let symlinkOk = true;
      try {
        await symlink(join(outside, 'secret.txt'), join(root, 'escape.txt'));
      } catch (e) {
        if (e && (e.code === 'EPERM' || e.code === 'ENOTSUP' || e.code === 'EACCES')) {
          symlinkOk = false;
        } else {
          throw e;
        }
      }
      if (!symlinkOk) {
        // Skip only when symlink creation is genuinely unavailable on this platform.
        return;
      }
      await assert.rejects(async () => {
        await resolveContainedFixturePath(root, 'escape.txt');
      }, /symlink fixture rejected/);
      const data = await import('node:fs/promises').then((m) => m.readFile(join(outside, 'secret.txt')));
      const hash = sha256Bytes(data);
      await assert.rejects(async () => {
        await verifyFixtureProvenance(
          [{ path: 'escape.txt', sha256: hash, commit: ZERO_COMMIT, bytes: data.length }],
          { fixturesRoot: root },
        );
      }, /symlink fixture rejected/);
    } finally {
      await rm(root, { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    }
  });

  it('rejects directory and FIFO fixture leaves', async () => {
    const root = await mkdtemp(join(tmpdir(), 'prov-file-type-'));
    try {
      await mkdir(join(root, 'directory'));
      await assert.rejects(
        resolveContainedFixturePath(root, 'directory'),
        /regular file/,
      );
      await execFileAsync('mkfifo', [join(root, 'pipe')]);
      await assert.rejects(
        resolveContainedFixturePath(root, 'pipe'),
        /regular file/,
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('strict git provenance: non-commit, missing path, wrong path, changed blob', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'prov-git-'));
    try {
      await initGitRepo(repo);
      const fixturesDir = join(repo, 'fixtures');
      await mkdir(join(fixturesDir, 'hello'), { recursive: true });
      await writeFile(join(fixturesDir, 'hello/input.txt'), 'Hello fixture content\n');
      await writeFile(join(fixturesDir, 'demo.txt'), 'demo fixture\n');
      await execFileAsync('git', ['add', 'fixtures'], { cwd: repo });
      await execFileAsync('git', ['commit', '-m', 'add fixtures'], { cwd: repo });
      const { stdout: headOut } = await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: repo });
      const commit = headOut.trim();
      const helloHash = await sha256File(join(fixturesDir, 'hello/input.txt'));
      const demoHash = await sha256File(join(fixturesDir, 'demo.txt'));

      // Positive: exact commit + path binding
      await verifyFixtureProvenance(
        [
          { path: 'hello/input.txt', sha256: helloHash, commit, bytes: 22 },
          { path: 'demo.txt', sha256: demoHash, commit, bytes: 13 },
        ],
        { fixturesRoot: fixturesDir, gitRoot: repo },
      );

      await assert.rejects(async () => {
        await verifyFixtureProvenance(
          [{ path: 'hello/input.txt', sha256: helloHash, commit, bytes: 22 }],
          { fixturesRoot: fixturesDir },
        );
      }, /git provenance requires gitRoot/);

      // Non-commit object (blob oid)
      const { stdout: blobOid } = await execFileAsync(
        'git',
        ['-C', repo, 'rev-parse', `${commit}:fixtures/hello/input.txt`],
      );
      await assert.rejects(async () => {
        await verifyFixtureProvenance(
          [{ path: 'hello/input.txt', sha256: helloHash, commit: blobOid.trim(), bytes: 22 }],
          { fixturesRoot: fixturesDir, gitRoot: repo },
        );
      }, /not a commit/);

      // Missing path at commit (file exists on disk with matching metadata, absent from tree)
      await writeFile(join(fixturesDir, 'not-in-git.txt'), 'Hello fixture content\n');
      await assert.rejects(async () => {
        await verifyFixtureProvenance(
          [{ path: 'not-in-git.txt', sha256: helloHash, commit, bytes: 22 }],
          { fixturesRoot: fixturesDir, gitRoot: repo },
        );
      }, /missing path/);

      // Wrong path binding: on-disk file at demo.txt matches forged hello metadata,
      // but commit's demo.txt blob is different content.
      await writeFile(join(fixturesDir, 'demo.txt'), 'Hello fixture content\n');
      await assert.rejects(async () => {
        await verifyFixtureProvenance(
          [{ path: 'demo.txt', sha256: helloHash, commit, bytes: 22 }],
          { fixturesRoot: fixturesDir, gitRoot: repo },
        );
      }, /git blob sha256 mismatch|wrong path/);

      // Changed blob: mutate working tree to match forged metadata while commit keeps original
      await writeFile(join(fixturesDir, 'hello/input.txt'), 'changed after commit\n');
      const changedHash = await sha256File(join(fixturesDir, 'hello/input.txt'));
      const changedBytes = Buffer.byteLength('changed after commit\n');
      await assert.rejects(async () => {
        await verifyFixtureProvenance(
          [{ path: 'hello/input.txt', sha256: changedHash, commit, bytes: changedBytes }],
          { fixturesRoot: fixturesDir, gitRoot: repo },
        );
      }, /git blob|differs from current fixture/);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  it('rejects a git symlink-mode blob even when the worktree leaf is regular', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'prov-git-mode-'));
    try {
      await initGitRepo(repo);
      const fixturesDir = join(repo, 'fixtures');
      await mkdir(fixturesDir, { recursive: true });
      await writeFile(join(fixturesDir, 'target.txt'), 'target data\n');
      await symlink('target.txt', join(fixturesDir, 'link.txt'));
      await execFileAsync('git', ['add', 'fixtures'], { cwd: repo });
      await execFileAsync('git', ['commit', '-m', 'add symlink fixture'], { cwd: repo });
      const { stdout } = await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: repo });
      await unlink(join(fixturesDir, 'link.txt'));
      await writeFile(join(fixturesDir, 'link.txt'), 'target.txt');
      const hash = await sha256File(join(fixturesDir, 'link.txt'));
      await assert.rejects(
        verifyFixtureProvenance(
          [{ path: 'link.txt', sha256: hash, commit: stdout.trim(), bytes: 10 }],
          { fixturesRoot: fixturesDir, gitRoot: repo },
        ),
        /regular-file git mode/,
      );
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });
});

describe('harness black-box guard', () => {
  it('cannot resolve product-internal imports (grep guard)', () => {
    const harnessSource = readFileSync('src/harness/blackbox.mjs', 'utf8');
    const publicBoundarySources = [
      harnessSource,
      readFileSync('bin/cce-eval.js', 'utf8'),
    ].join('\n');
    assert.doesNotMatch(harnessSource, /from\s+['"].*codex-co-engineer\/src\//);
    assert.doesNotMatch(harnessSource, /require\(['"].*codex-co-engineer/);
    assert.doesNotMatch(publicBoundarySources, /\bnpx\b/u);
    assert.match(harnessSource, /execFile.*npm/);
    assert.match(harnessSource, /execFile.*node/);
    assert.match(harnessSource, /--offline/u);
    assert.match(harnessSource, /--ignore-scripts/u);
    assert.match(harnessSource, /--no-audit/u);
    assert.match(harnessSource, /--no-fund/u);
  });

  it('assertNoInternalImport blocks internal specifiers', () => {
    assert.throws(() => assertNoInternalImport('codex-co-engineer/src/internal/foo'), /internal import disallowed/);
    assert.throws(() => assertNoInternalImport('some-pkg/private/bar'), /internal import disallowed/);
    assert.doesNotThrow(() => assertNoInternalImport('codex-co-engineer'));
    assert.doesNotThrow(() => assertNoInternalImport('@scope/pkg'));
  });

  it('produces bounded redact-safe output', async () => {
    const { runCampaign } = await import('../src/harness/blackbox.mjs');
    const td = await mkdtemp(join(tmpdir(), 'bb-prod-'));
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-fix-'));
    try {
      const secretOutput = [
        'token=topsecret with trailing words',
        'Authorization: Bearer header-secret trailing-data',
        '-----BEGIN PRIVATE KEY-----',
        'A'.repeat(120),
        '🙂'.repeat(2000),
      ].join('\n');
      const { tarballPath: tgzPath } = await packMockProduct(td, { output: secretOutput });
      const sha = await sha256File(tgzPath);
      await mkdir(join(fixtureRoot, 'hello'), { recursive: true });
      await writeFile(join(fixtureRoot, 'hello/input.txt'), 'Hello fixture content\n');
      const fixtureHash = await sha256File(join(fixtureRoot, 'hello/input.txt'));

      const manifest = {
        schemaVersion: '1.0.0',
        campaignId: 'bb-run-01',
        createdAt: '2026-08-21T00:00:00.000Z',
        harnessVersion: '3.3.0',
        product: { tarballSha256: sha, version: '3.3.0' },
        fixtures: [{ path: 'hello/input.txt', sha256: fixtureHash, commit: ZERO_COMMIT, bytes: 22 }],
        cases: [{ id: 'case-1', fixture: 'hello/input.txt', prompt: 'hello prompt' }],
      };
      const summary = await runCampaign(manifest, { tarballPath: tgzPath, fixturesRoot: fixtureRoot });
      assert.equal(summary.campaignId, 'bb-run-01');
      assert.equal(summary.totalCases, 1);
      for (const r of summary.results) {
        assert.ok(Buffer.byteLength(r.boundedOutput, 'utf8') <= 4000);
        assert.ok(!r.boundedOutput.includes('-----BEGIN'), 'should not leak pem');
        assert.ok(!r.boundedOutput.includes('topsecret'), 'should redact successful secret output');
        assert.ok(!r.boundedOutput.includes('trailing words'), 'should redact the whole credential line');
        assert.ok(!r.boundedOutput.includes('header-secret'), 'should redact authorization headers');
        assert.ok(!r.boundedOutput.includes('A'.repeat(60)), 'should redact base64-like output');
        assert.match(r.boundedOutput, /\[REDACTED/);
      }
      assert.ok(Buffer.byteLength(JSON.stringify(summary), 'utf8') <= 256 * 1024);
    } finally {
      await rm(td, { recursive: true, force: true });
      await rm(fixtureRoot, { recursive: true, force: true });
    }
  });

  it('resolves a relative tarball once before entering the case workdir', async () => {
    const { runCampaign } = await import('../src/harness/blackbox.mjs');
    const td = await mkdtemp(join(tmpdir(), 'bb-relative-prod-'));
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-relative-fix-'));
    try {
      const { tarballPath: tgzPath } = await packMockProduct(td);
      const manifest = await makeCampaignManifest(tgzPath, fixtureRoot, { campaignId: 'bb-relative-01' });
      const summary = await runCampaign(manifest, {
        tarballPath: relative(process.cwd(), tgzPath),
        fixturesRoot: fixtureRoot,
      });
      assert.equal(summary.passed, 1);
    } finally {
      await rm(td, { recursive: true, force: true });
      await rm(fixtureRoot, { recursive: true, force: true });
    }
  });

  it('rejects a symlink tarball instead of hashing and reopening it', async () => {
    const { runCampaign } = await import('../src/harness/blackbox.mjs');
    const td = await mkdtemp(join(tmpdir(), 'bb-symlink-prod-'));
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-symlink-fix-'));
    try {
      const { tarballPath: tgzPath } = await packMockProduct(td);
      const linkedPath = join(td, 'linked-product.tgz');
      await symlink(tgzPath, linkedPath);
      const manifest = await makeCampaignManifest(tgzPath, fixtureRoot, { campaignId: 'bb-symlink-product' });
      await assert.rejects(
        runCampaign(manifest, { tarballPath: linkedPath, fixturesRoot: fixtureRoot }),
        /without following symlinks/,
      );
    } finally {
      await rm(td, { recursive: true, force: true });
      await rm(fixtureRoot, { recursive: true, force: true });
    }
  });

  it('keeps caller-owned work roots after successful and failed cases', async () => {
    const { runCampaign } = await import('../src/harness/blackbox.mjs');
    const td = await mkdtemp(join(tmpdir(), 'bb-owned-prod-'));
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-owned-fix-'));
    const successRoot = await mkdtemp(join(tmpdir(), 'bb-caller-success-'));
    const failureRoot = await mkdtemp(join(tmpdir(), 'bb-caller-failure-'));
    try {
      const { tarballPath: tgzPath } = await packMockProduct(td);
      const manifest = await makeCampaignManifest(tgzPath, fixtureRoot, { campaignId: 'bb-owned-success' });
      const success = await runCampaign(manifest, {
        tarballPath: tgzPath,
        fixturesRoot: fixtureRoot,
        workRoot: successRoot,
      });
      assert.equal(success.passed, 1);
      await access(successRoot);

      const failedManifest = {
        ...manifest,
        campaignId: 'bb-owned-failure',
        cases: [{
          id: 'case-1',
          fixture: 'hello/input.txt',
          prompt: 'hello prompt',
          expectedArtifacts: ['missing.txt'],
        }],
      };
      const failed = await runCampaign(failedManifest, {
        tarballPath: tgzPath,
        fixturesRoot: fixtureRoot,
        workRoot: failureRoot,
      });
      assert.equal(failed.failed, 1);
      await access(failureRoot);
    } finally {
      await rm(td, { recursive: true, force: true });
      await rm(fixtureRoot, { recursive: true, force: true });
      await rm(successRoot, { recursive: true, force: true });
      await rm(failureRoot, { recursive: true, force: true });
    }
  });

  it('fails closed when the packed artifact has an unbundled dependency', async () => {
    const { runCampaign } = await import('../src/harness/blackbox.mjs');
    const td = await mkdtemp(join(tmpdir(), 'bb-offline-prod-'));
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-offline-fix-'));
    try {
      const { tarballPath: tgzPath } = await packMockProduct(td, {
        dependencies: { 'cce-e01-dependency-that-must-never-be-fetched': '1.0.0' },
      });
      const manifest = await makeCampaignManifest(tgzPath, fixtureRoot, { campaignId: 'bb-offline-01' });
      const summary = await runCampaign(manifest, { tarballPath: tgzPath, fixturesRoot: fixtureRoot });
      assert.equal(summary.failed, 1);
      assert.match(summary.results[0].error, /install failed/);
    } finally {
      await rm(td, { recursive: true, force: true });
      await rm(fixtureRoot, { recursive: true, force: true });
    }
  });

  it('applies limits.timeoutMs as a case timeout ceiling', () => {
    assert.equal(resolveCaseTimeoutMs({ timeoutMs: 5000 }, { limits: { timeoutMs: 250 } }), 250);
    assert.equal(resolveCaseTimeoutMs({}, { limits: { timeoutMs: 250 } }), 250);
    assert.equal(resolveCaseTimeoutMs({ timeoutMs: 5000 }, {}), 5000);
    assert.equal(resolveCaseTimeoutMs({}, {}), 30_000);
    assert.equal(remainingCaseBudgetMs(1_000, 750), 250);
    assert.throws(() => remainingCaseBudgetMs(1_000, 1_000), /budget exhausted/);
  });

  it('uses one aggregate timeout budget for a real case', async () => {
    const td = await mkdtemp(join(tmpdir(), 'bb-budget-prod-'));
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-budget-fix-'));
    try {
      const { tarballPath: tgzPath } = await packMockProduct(td, { delayMs: 1_000 });
      const manifest = await makeCampaignManifest(tgzPath, fixtureRoot, {
        campaignId: 'bb-budget-01',
        limits: { timeoutMs: 1 },
      });
      const summary = await runCampaign(manifest, { tarballPath: tgzPath, fixturesRoot: fixtureRoot });
      assert.equal(summary.passed, 0);
      assert.equal(summary.failed, 1);
      assert.match(summary.results[0].error, /timeout|budget exhausted|install failed/i);
    } finally {
      await rm(td, { recursive: true, force: true });
      await rm(fixtureRoot, { recursive: true, force: true });
    }
  });

  it('scrubs Node startup injection from public-bin execution', async () => {
    const td = await mkdtemp(join(tmpdir(), 'bb-env-prod-'));
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-env-fix-'));
    const oldNodeOptions = process.env.NODE_OPTIONS;
    const oldNodePath = process.env.NODE_PATH;
    const oldProbeSecret = process.env.CCE_E01_PROBE_SECRET;
    try {
      const body = `process.stdout.write(JSON.stringify({ nodeOptions: process.env.NODE_OPTIONS, nodePath: process.env.NODE_PATH, probeSecret: process.env.CCE_E01_PROBE_SECRET }));`;
      const { tarballPath: tgzPath } = await packMockProduct(td, { body });
      const manifest = await makeCampaignManifest(tgzPath, fixtureRoot, { campaignId: 'bb-env-01' });
      process.env.NODE_OPTIONS = '--no-warnings';
      process.env.NODE_PATH = '/tmp/cce-e01-node-path-must-not-propagate';
      process.env.CCE_E01_PROBE_SECRET = 'must-not-propagate';
      const summary = await runCampaign(manifest, { tarballPath: tgzPath, fixturesRoot: fixtureRoot });
      assert.equal(summary.passed, 1);
      assert.deepEqual(JSON.parse(summary.results[0].boundedOutput), {});
    } finally {
      if (oldNodeOptions === undefined) delete process.env.NODE_OPTIONS;
      else process.env.NODE_OPTIONS = oldNodeOptions;
      if (oldNodePath === undefined) delete process.env.NODE_PATH;
      else process.env.NODE_PATH = oldNodePath;
      if (oldProbeSecret === undefined) delete process.env.CCE_E01_PROBE_SECRET;
      else process.env.CCE_E01_PROBE_SECRET = oldProbeSecret;
      await rm(td, { recursive: true, force: true });
      await rm(fixtureRoot, { recursive: true, force: true });
    }
  });

  it('does not accept a symlink as an expected artifact', async () => {
    const td = await mkdtemp(join(tmpdir(), 'bb-artifact-prod-'));
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-artifact-fix-'));
    try {
      const body = `require('node:fs').symlinkSync('fixture.input', 'evidence.txt');`;
      const { tarballPath: tgzPath } = await packMockProduct(td, { body });
      const manifest = await makeCampaignManifest(tgzPath, fixtureRoot, {
        campaignId: 'bb-artifact-01',
        cases: [{
          id: 'case-1',
          fixture: 'hello/input.txt',
          prompt: 'artifact check',
          expectedArtifacts: ['evidence.txt'],
        }],
      });
      const summary = await runCampaign(manifest, { tarballPath: tgzPath, fixturesRoot: fixtureRoot });
      assert.equal(summary.failed, 1);
      assert.match(summary.results[0].error, /missing artifacts: evidence\.txt/);
    } finally {
      await rm(td, { recursive: true, force: true });
      await rm(fixtureRoot, { recursive: true, force: true });
    }
  });

  it('fits maximum-shape results to the exact compact JSON byte limit', () => {
    const summary = {
      campaignId: 'max-summary',
      harnessVersion: '3.3.0',
      schemaVersion: '1.0.0',
      productSha256: 'a'.repeat(64),
      totalCases: 64,
      passed: 0,
      failed: 64,
      results: Array.from({ length: 64 }, (_, index) => ({
        id: `case-${index}`,
        ok: false,
        error: `failure-${index}-${'"\\\n'.repeat(700)}`,
        boundedOutput: `output-${index}-${'🙂'.repeat(1000)}`,
        exitCode: 1,
      })),
      digest: '0123456789abcdef',
    };
    const fitted = fitSummaryToByteLimit(summary);
    assert.equal(fitted.results.length, 64);
    assert.equal(fitted.digest, summary.digest);
    assert.ok(Buffer.byteLength(JSON.stringify(fitted), 'utf8') <= 256 * 1024);
  });

  it('CLI exits nonzero when a completed campaign has failed cases', async () => {
    const td = await mkdtemp(join(tmpdir(), 'bb-cli-fail-prod-'));
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-cli-fail-fix-'));
    const manifestRoot = await mkdtemp(join(tmpdir(), 'bb-cli-fail-manifest-'));
    try {
      const { tarballPath: tgzPath } = await packMockProduct(td, { output: 'intentional failure\n', exitCode: 7 });
      const manifest = await makeCampaignManifest(tgzPath, fixtureRoot, { campaignId: 'bb-cli-fail-01' });
      const manifestPath = join(manifestRoot, 'manifest.json');
      await writeFile(manifestPath, JSON.stringify(manifest));
      await assert.rejects(
        execFileAsync('node', [
          'bin/cce-eval.js',
          'run',
          manifestPath,
          '--tarball',
          tgzPath,
          '--fixtures',
          fixtureRoot,
        ], { cwd: process.cwd() }),
        (error) => {
          assert.equal(error.code, 1);
          assert.match(error.stderr, /campaign failed/i);
          const summary = JSON.parse(error.stdout.trim());
          assert.equal(summary.failed, 1);
          return true;
        },
      );
    } finally {
      await rm(td, { recursive: true, force: true });
      await rm(fixtureRoot, { recursive: true, force: true });
      await rm(manifestRoot, { recursive: true, force: true });
    }
  });

  it('fails product sha mismatch provenance', async () => {
    const { runCampaign } = await import('../src/harness/blackbox.mjs');
    const td = await mkdtemp(join(tmpdir(), 'bb-prod2-'));
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-fix2-'));
    try {
      const { tarballPath: tgzPath } = await packMockProduct(td);
      await mkdir(join(fixtureRoot, 'hello'), { recursive: true });
      await writeFile(join(fixtureRoot, 'hello/input.txt'), 'Hello fixture content\n');
      const fixtureHash = await sha256File(join(fixtureRoot, 'hello/input.txt'));
      const manifest = {
        schemaVersion: '1.0.0',
        campaignId: 'bb-mismatch-01',
        createdAt: '2026-08-21T00:00:00.000Z',
        harnessVersion: '3.3.0',
        product: { tarballSha256: '0'.repeat(64), version: '3.3.0' },
        fixtures: [{ path: 'hello/input.txt', sha256: fixtureHash, commit: ZERO_COMMIT }],
        cases: [{ id: 'case-1', fixture: 'hello/input.txt', prompt: 'hello' }],
      };
      await assert.rejects(async () => {
        await runCampaign(manifest, { tarballPath: tgzPath, fixturesRoot: fixtureRoot });
      }, /product tarball SHA-256 mismatch/);
    } finally {
      await rm(td, { recursive: true, force: true });
      await rm(fixtureRoot, { recursive: true, force: true });
    }
  });

  it('rejects signed envelope without trusted keys (fail-closed)', async () => {
    const { runCampaign } = await import('../src/harness/blackbox.mjs');
    const td = await mkdtemp(join(tmpdir(), 'bb-signed-nokeys-'));
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-fix-nokeys-'));
    try {
      const { tarballPath: tgzPath } = await packMockProduct(td);
      const sha = await sha256File(tgzPath);
      await mkdir(join(fixtureRoot, 'hello'), { recursive: true });
      await writeFile(join(fixtureRoot, 'hello/input.txt'), 'Hello fixture content\n');
      const fixtureHash = await sha256File(join(fixtureRoot, 'hello/input.txt'));
      const manifest = {
        schemaVersion: '1.0.0',
        campaignId: 'bb-signed-nokeys',
        createdAt: '2026-08-21T00:00:00.000Z',
        harnessVersion: '3.3.0',
        product: { tarballSha256: sha, version: '3.3.0' },
        fixtures: [{ path: 'hello/input.txt', sha256: fixtureHash, commit: ZERO_COMMIT, bytes: 22 }],
        cases: [{ id: 'case-1', fixture: 'hello/input.txt', prompt: 'hello' }],
      };
      const kp = generateEd25519KeyPair();
      const envelope = signManifest(manifest, kp.privatePem, kp.keyId);
      await assert.rejects(async () => {
        await runCampaign(envelope, { tarballPath: tgzPath, fixturesRoot: fixtureRoot });
      }, /no trusted keys|manifest signature invalid/);
      await assert.rejects(async () => {
        await runCampaign(envelope, { tarballPath: tgzPath, fixturesRoot: fixtureRoot, trustedKeys: {} });
      }, /no trusted keys|manifest signature invalid/);
      await assert.rejects(async () => {
        await runCampaign(manifest, {
          tarballPath: tgzPath,
          fixturesRoot: fixtureRoot,
          trustedKeys: { [kp.keyId]: kp.publicPem },
        });
      }, /signed manifest envelope required/);

      const tampered = structuredClone(envelope);
      tampered.manifest.description = 'changed after signing';
      await assert.rejects(async () => {
        await runCampaign(tampered, {
          tarballPath: tgzPath,
          fixturesRoot: fixtureRoot,
          trustedKeys: { [kp.keyId]: kp.publicPem },
        });
      }, /signature does not verify|manifest signature invalid/);

      const unrelated = generateEd25519KeyPair();
      await assert.rejects(async () => {
        await runCampaign(envelope, {
          tarballPath: tgzPath,
          fixturesRoot: fixtureRoot,
          trustedKeys: { [unrelated.keyId]: unrelated.publicPem },
        });
      }, /unknown key|manifest signature invalid/);

      const tamperedPath = join(td, 'tampered-envelope.json');
      const envelopePath = join(td, 'signed-envelope.json');
      const publicPath = join(td, 'signer-public.pem');
      const unrelatedPublicPath = join(td, 'unrelated-public.pem');
      await writeFile(tamperedPath, JSON.stringify(tampered));
      await writeFile(envelopePath, JSON.stringify(envelope));
      await writeFile(publicPath, kp.publicPem);
      await writeFile(unrelatedPublicPath, unrelated.publicPem);
      for (const [candidatePath, keyPath, expected] of [
        [tamperedPath, publicPath, /signature|verify/i],
        [envelopePath, unrelatedPublicPath, /unknown key/i],
      ]) {
        await assert.rejects(
          execFileAsync('node', [
            'bin/cce-eval.js',
            'run',
            candidatePath,
            '--tarball',
            tgzPath,
            '--fixtures',
            fixtureRoot,
            '--public',
            keyPath,
          ], { cwd: process.cwd() }),
          (error) => {
            assert.notEqual(error.code, 0);
            assert.match(error.stderr, expected);
            return true;
          },
        );
      }
    } finally {
      await rm(td, { recursive: true, force: true });
      await rm(fixtureRoot, { recursive: true, force: true });
    }
  });

  it('accepts valid signed envelope with trusted keys', async () => {
    const { runCampaign } = await import('../src/harness/blackbox.mjs');
    const td = await mkdtemp(join(tmpdir(), 'bb-signed-ok-'));
    const fixtureRoot = await mkdtemp(join(tmpdir(), 'bb-fix-ok-'));
    const campaignTemp = await mkdtemp(join(tmpdir(), 'bb-owned-root-'));
    try {
      const { tarballPath: tgzPath } = await packMockProduct(td);
      const sha = await sha256File(tgzPath);
      await initGitRepo(fixtureRoot);
      await mkdir(join(fixtureRoot, 'hello'), { recursive: true });
      await writeFile(join(fixtureRoot, 'hello/input.txt'), 'Hello fixture content\n');
      const fixtureHash = await sha256File(join(fixtureRoot, 'hello/input.txt'));
      const manifest = {
        schemaVersion: '1.0.0',
        campaignId: 'bb-signed-ok',
        createdAt: '2026-08-21T00:00:00.000Z',
        harnessVersion: '3.3.0',
        product: { tarballSha256: sha, version: '3.3.0' },
        fixtures: [{ path: 'hello/input.txt', sha256: fixtureHash, commit: ZERO_COMMIT, bytes: 22 }],
        cases: [{ id: 'case-1', fixture: 'hello/input.txt', prompt: 'hello' }],
      };
      const kp = generateEd25519KeyPair();
      const unpinnedEnvelope = signManifest(manifest, kp.privatePem, kp.keyId);
      await assert.rejects(
        runCampaign(unpinnedEnvelope, {
          tarballPath: tgzPath,
          fixturesRoot: fixtureRoot,
          trustedKeys: { [kp.keyId]: kp.publicPem },
        }),
        /non-zero fixture commit provenance/,
      );

      await execFileAsync('git', ['add', 'hello/input.txt'], { cwd: fixtureRoot });
      await execFileAsync('git', ['commit', '-m', 'add signed fixture'], { cwd: fixtureRoot });
      const { stdout } = await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: fixtureRoot });
      const pinnedManifest = {
        ...manifest,
        fixtures: [{ ...manifest.fixtures[0], commit: stdout.trim() }],
      };
      const envelope = signManifest(pinnedManifest, kp.privatePem, kp.keyId);
      const summary = await runCampaign(envelope, {
        tarballPath: tgzPath,
        fixturesRoot: fixtureRoot,
        trustedKeys: { [kp.keyId]: kp.publicPem },
        tempParent: campaignTemp,
      });
      assert.equal(summary.campaignId, 'bb-signed-ok');
      assert.equal(summary.passed, 1);
      assert.deepEqual(await readdir(campaignTemp), [], 'harness-owned campaign root must be removed');
    } finally {
      await rm(td, { recursive: true, force: true });
      await rm(fixtureRoot, { recursive: true, force: true });
      await rm(campaignTemp, { recursive: true, force: true });
    }
  });
});

describe('unsafe path rejection in schema', () => {
  it('rejects cases referencing ../', async () => {
    const { validateManifest } = await import('../src/manifest/schema.mjs');
    const m = {
      schemaVersion: '1.0.0',
      campaignId: 'unsafe-path-01',
      createdAt: '2026-08-21T00:00:00.000Z',
      harnessVersion: '3.3.0',
      product: { tarballSha256: 'a'.repeat(64) },
      fixtures: [{ path: 'hello/input.txt', sha256: 'b'.repeat(64), commit: 'c'.repeat(40) }],
      cases: [{ id: 'case-1', fixture: '../../etc/passwd', prompt: 'hi' }],
    };
    const r = validateManifest(m);
    assert.equal(r.ok, false);
  });
});
