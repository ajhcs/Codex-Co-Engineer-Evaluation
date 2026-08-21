import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalize, canonicalJsonString } from '../src/manifest/canonicalize.mjs';
import { validateManifest, isSafeRelativePath } from '../src/manifest/schema.mjs';
import { generateEd25519KeyPair, signManifest, verifySignedManifest } from '../src/manifest/signing.mjs';
import { chmod, lstat, mkdtemp, readFile, readdir, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { cmdKeygen } from '../src/cli/commands.mjs';

describe('canonicalize', () => {
  it('sorts keys deterministically', () => {
    const a = { b: 1, a: 2, c: { z: 3, y: 4 } };
    const b = { a: 2, c: { y: 4, z: 3 }, b: 1 };
    assert.equal(canonicalize(a).toString('utf8'), canonicalize(b).toString('utf8'));
  });
  it('is bounded and rejects oversize', () => {
    const big = { x: 'a'.repeat(70*1024) };
    assert.throws(() => canonicalize(big), /exceeds/);
  });
  it('rejects unsafe types', () => {
    assert.throws(() => canonicalize({ x: Infinity }));
  });
});

describe('schema', () => {
  const valid = {
    schemaVersion: "1.0.0",
    campaignId: "test-01",
    createdAt: "2026-08-21T00:00:00.000Z",
    harnessVersion: "3.3.0",
    product: { tarballSha256: "a".repeat(64) },
    fixtures: [{ path: "hello/input.txt", sha256: "b".repeat(64), commit: "c".repeat(40), bytes: 10 }],
    cases: [{ id: "case-1", fixture: "hello/input.txt", prompt: "hello" }]
  };
  it('accepts valid manifest', () => {
    const r = validateManifest(valid);
    assert.equal(r.ok, true);
  });
  it('accepts exact RFC-3339 UTC seconds with or without fractional milliseconds', () => {
    for (const createdAt of [
      '2026-08-21T00:00:00Z',
      '2026-08-21T00:00:00.1Z',
      '2026-08-21T00:00:00.12Z',
      '2026-08-21T00:00:00.123Z',
    ]) {
      const manifest = structuredClone(valid);
      manifest.createdAt = createdAt;
      assert.equal(validateManifest(manifest).ok, true, createdAt);
    }
    const impossible = structuredClone(valid);
    impossible.createdAt = '2026-02-30T00:00:00Z';
    assert.equal(validateManifest(impossible).ok, false);
  });
  it('rejects unsafe path traversal', () => {
    const m = structuredClone(valid);
    m.fixtures[0].path = "../etc/passwd";
    const r = validateManifest(m);
    assert.equal(r.ok, false);
    assert.match(r.errors.join(' '), /safe relative path/);
  });
  it('rejects absolute path', () => {
    const m = structuredClone(valid);
    m.cases[0].fixture = "/absolute.txt";
    m.fixtures[0].path = "/absolute.txt";
    const r = validateManifest(m);
    assert.equal(r.ok, false);
  });
  it('rejects unknown field', () => {
    const m = structuredClone(valid);
    m.extra = 1;
    const r = validateManifest(m);
    assert.equal(r.ok, false);
    assert.match(r.errors.join(' '), /unknown field/);
  });
  it('isSafeRelativePath checks', () => {
    assert.equal(isSafeRelativePath("a/b.txt"), true);
    assert.equal(isSafeRelativePath("../a"), false);
    assert.equal(isSafeRelativePath("/a"), false);
    assert.equal(isSafeRelativePath("a//b"), false);
    assert.equal(isSafeRelativePath(""), false);
    assert.equal(isSafeRelativePath("a/../b"), false);
  });
  it('rejects bad sha', () => {
    const m = structuredClone(valid);
    m.product.tarballSha256 = "ZZZ";
    const r = validateManifest(m);
    assert.equal(r.ok, false);
  });
});

describe('signing', () => {
  it('never prints a private key fallback and requires distinct output paths', async () => {
    await assert.rejects(() => cmdKeygen(), /requires separate private and public output paths/);
    const root = await mkdtemp(join(tmpdir(), 'cce-keygen-'));
    try {
      const privatePath = join(root, 'private.pem');
      const publicPath = join(root, 'public.pem');
      await assert.rejects(() => cmdKeygen(privatePath, privatePath), /must differ/);
      const pair = await cmdKeygen(privatePath, publicPath);
      assert.match(await readFile(privatePath, 'utf8'), /BEGIN PRIVATE KEY/);
      assert.match(await readFile(publicPath, 'utf8'), /BEGIN PUBLIC KEY/);
      assert.equal((await stat(privatePath)).mode & 0o077, 0);
      await chmod(privatePath, 0o644);
      await cmdKeygen(privatePath, publicPath);
      assert.equal((await stat(privatePath)).mode & 0o077, 0, 'overwrite must restore private mode');

      const privateVictim = join(root, 'private-victim.txt');
      const publicVictim = join(root, 'public-victim.txt');
      await writeFile(privateVictim, 'private victim must remain untouched');
      await writeFile(publicVictim, 'public victim must remain untouched');
      await rm(privatePath);
      await rm(publicPath);
      await symlink(privateVictim, privatePath);
      await symlink(publicVictim, publicPath);
      await cmdKeygen(privatePath, publicPath);
      assert.equal((await lstat(privatePath)).isSymbolicLink(), false);
      assert.equal((await lstat(publicPath)).isSymbolicLink(), false);
      assert.equal(await readFile(privateVictim, 'utf8'), 'private victim must remain untouched');
      assert.equal(await readFile(publicVictim, 'utf8'), 'public victim must remain untouched');
      assert.equal((await stat(privatePath)).mode & 0o077, 0);
      assert.equal((await readdir(root)).some((name) => name.endsWith('.tmp')), false);
      assert.equal(pair.privatePem.includes('BEGIN PRIVATE KEY'), true);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('signs and verifies roundtrip', () => {
    const manifest = {
      schemaVersion: "1.0.0",
      campaignId: "sig-test-01",
      createdAt: "2026-08-21T00:00:00.000Z",
      harnessVersion: "3.3.0",
      product: { tarballSha256: "a".repeat(64) },
      fixtures: [{ path: "hello/input.txt", sha256: "b".repeat(64), commit: "c".repeat(40) }],
      cases: [{ id: "case-1", fixture: "hello/input.txt", prompt: "hello" }]
    };
    const kp = generateEd25519KeyPair();
    const env = signManifest(manifest, kp.privatePem, kp.keyId);
    const vr = verifySignedManifest(env, { [kp.keyId]: kp.publicPem });
    assert.equal(vr.ok, true);
  });

  it('detects tamper (canonical bytes changed)', () => {
    const manifest = {
      schemaVersion: "1.0.0",
      campaignId: "sig-tamper-01",
      createdAt: "2026-08-21T00:00:00.000Z",
      harnessVersion: "3.3.0",
      product: { tarballSha256: "a".repeat(64) },
      fixtures: [{ path: "hello/input.txt", sha256: "b".repeat(64), commit: "c".repeat(40) }],
      cases: [{ id: "case-1", fixture: "hello/input.txt", prompt: "hello" }]
    };
    const kp = generateEd25519KeyPair();
    const env = signManifest(manifest, kp.privatePem, kp.keyId);
    // tamper manifest
    env.manifest.campaignId = "tampered-id";
    const vr = verifySignedManifest(env, { [kp.keyId]: kp.publicPem });
    assert.equal(vr.ok, false);
    assert.match(vr.errors.join(' '), /does not verify/);
  });

  it('rejects unknown key', () => {
    const manifest = {
      schemaVersion: "1.0.0",
      campaignId: "sig-unknown-01",
      createdAt: "2026-08-21T00:00:00.000Z",
      harnessVersion: "3.3.0",
      product: { tarballSha256: "a".repeat(64) },
      fixtures: [{ path: "hello/input.txt", sha256: "b".repeat(64), commit: "c".repeat(40) }],
      cases: [{ id: "case-1", fixture: "hello/input.txt", prompt: "hello" }]
    };
    const kp1 = generateEd25519KeyPair();
    const kp2 = generateEd25519KeyPair();
    const env = signManifest(manifest, kp1.privatePem, kp1.keyId);
    const vr = verifySignedManifest(env, { [kp2.keyId]: kp2.publicPem });
    assert.equal(vr.ok, false);
    assert.match(vr.errors.join(' '), /unknown key/);
  });

  it('fails without trusted keys', () => {
    const manifest = {
      schemaVersion: "1.0.0",
      campaignId: "sig-nokey",
      createdAt: "2026-08-21T00:00:00.000Z",
      harnessVersion: "3.3.0",
      product: { tarballSha256: "a".repeat(64) },
      fixtures: [{ path: "hello/input.txt", sha256: "b".repeat(64), commit: "c".repeat(40) }],
      cases: [{ id: "case-1", fixture: "hello/input.txt", prompt: "hello" }]
    };
    const kp = generateEd25519KeyPair();
    const env = signManifest(manifest, kp.privatePem, kp.keyId);
    const vr = verifySignedManifest(env, {});
    assert.equal(vr.ok, false);
  });

  it('canonicalization is order-independent for signing', () => {
    const kp = generateEd25519KeyPair();
    const m1 = {
      schemaVersion: "1.0.0",
      campaignId: "order-test",
      createdAt: "2026-08-21T00:00:00.000Z",
      harnessVersion: "3.3.0",
      product: { tarballSha256: "a".repeat(64) },
      fixtures: [{ path: "hello/input.txt", sha256: "b".repeat(64), commit: "c".repeat(40) }],
      cases: [{ id: "case-1", fixture: "hello/input.txt", prompt: "hello" }],
      description: "x"
    };
    const m2 = {
      description: "x",
      cases: [{ prompt: "hello", fixture: "hello/input.txt", id: "case-1" }],
      fixtures: [{ commit: "c".repeat(40), sha256: "b".repeat(64), path: "hello/input.txt" }],
      product: { tarballSha256: "a".repeat(64) },
      harnessVersion: "3.3.0",
      createdAt: "2026-08-21T00:00:00.000Z",
      campaignId: "order-test",
      schemaVersion: "1.0.0"
    };
    const env = signManifest(m1, kp.privatePem, kp.keyId);
    // verify with reordered manifest (same canonical bytes) should still fail if we replace manifest with reordered version but same data?
    // Instead test that canonical bytes equal
    assert.equal(canonicalize(m1).toString('utf8'), canonicalize(m2).toString('utf8'));
    const env2 = { manifest: m2, signatures: env.signatures };
    const vr = verifySignedManifest(env2, { [kp.keyId]: kp.publicPem });
    assert.equal(vr.ok, true);
  });
});
