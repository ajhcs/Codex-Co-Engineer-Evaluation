import { open, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { basename, dirname, join, resolve } from 'node:path';
import { assertValidManifest } from '../manifest/schema.mjs';
import { canonicalize } from '../manifest/canonicalize.mjs';
import { generateEd25519KeyPair, signManifest, verifySignedManifest } from '../manifest/signing.mjs';
import { sha256File } from '../harness/provenance.mjs';
import { runCampaign } from '../harness/blackbox.mjs';
import { runScenario } from '../fleet/scenario.mjs';

export async function cmdValidate(manifestPath) {
  const data = await readFile(resolve(manifestPath), 'utf8');
  const obj = JSON.parse(data);
  const manifest = obj.manifest ? obj.manifest : obj;
  assertValidManifest(manifest);
  const bytes = canonicalize(manifest);
  console.log(`schema valid: ${manifest.campaignId} (${bytes.length} bytes canonical; signatures not checked)`);
  return manifest;
}

export async function cmdCanonicalize(manifestPath, outPath) {
  const data = await readFile(resolve(manifestPath), 'utf8');
  const obj = JSON.parse(data);
  const manifest = obj.manifest ? obj.manifest : obj;
  assertValidManifest(manifest);
  const bytes = canonicalize(manifest);
  if (outPath) await writeFile(resolve(outPath), bytes);
  else process.stdout.write(bytes);
  return bytes;
}

export async function cmdKeygen(outPrivate, outPublic) {
  if (!outPrivate || !outPublic) {
    throw new Error('cmdKeygen requires separate private and public output paths');
  }
  const privatePath = resolve(outPrivate);
  const publicPath = resolve(outPublic);
  if (privatePath === publicPath) throw new Error('private and public output paths must differ');
  const kp = generateEd25519KeyPair();
  await atomicWriteFile(privatePath, kp.privatePem, 0o600);
  await atomicWriteFile(publicPath, kp.publicPem, 0o644);
  console.log(`keyId: ${kp.keyId}`);
  console.log(`private key written to ${privatePath}`);
  console.log(`public key written to ${publicPath}`);
  return kp;
}

async function atomicWriteFile(targetPath, contents, mode) {
  const temporaryPath = join(
    dirname(targetPath),
    `.${basename(targetPath)}.${process.pid}.${randomUUID()}.tmp`,
  );
  let handle;
  try {
    handle = await open(temporaryPath, 'wx', mode);
    await handle.writeFile(contents);
    await handle.sync();
    await handle.close();
    handle = null;
    // POSIX rename replaces the directory entry itself, so a pre-existing
    // symlink is never followed and the 0600 private file appears atomically.
    await rename(temporaryPath, targetPath);
  } finally {
    if (handle) await handle.close().catch(() => {});
    await rm(temporaryPath, { force: true }).catch(() => {});
  }
}

export async function cmdSign(manifestPath, privatePemPath, outPath) {
  const data = await readFile(resolve(manifestPath), 'utf8');
  const obj = JSON.parse(data);
  const manifest = obj.manifest ? obj.manifest : obj;
  assertValidManifest(manifest);
  const privatePem = await readFile(resolve(privatePemPath), 'utf8');
  const envelope = signManifest(manifest, privatePem);
  const json = JSON.stringify(envelope, null, 2) + '\n';
  if (outPath) {
    await writeFile(resolve(outPath), json);
    console.log(`signed with keyId ${envelope.signatures[0].keyId}`);
  } else {
    process.stdout.write(json);
    console.error(`signed with keyId ${envelope.signatures[0].keyId}`);
  }
  return envelope;
}

export async function cmdVerify(envelopePath, publicPemPath) {
  const data = await readFile(resolve(envelopePath), 'utf8');
  const envelope = JSON.parse(data);
  const publicPem = await readFile(resolve(publicPemPath), 'utf8');
  // derive keyId
  const { fingerprint } = await import('../manifest/signing.mjs');
  const keyId = fingerprint(publicPem);
  const r = verifySignedManifest(envelope, { [keyId]: publicPem });
  if (!r.ok) {
    console.error(`verify failed: ${r.errors.join('; ')}`);
    process.exitCode = 1;
    return r;
  }
  console.log(`verify ok: keyId ${keyId}`);
  return r;
}

export async function cmdRun(envelopeOrManifestPath, opts) {
  const data = await readFile(resolve(envelopeOrManifestPath), 'utf8');
  const envelope = JSON.parse(data);
  const sum = await runCampaign(envelope, opts);
  // Emit the exact compact representation whose UTF-8 byte bound the harness
  // enforces; pretty-print expansion would violate the advertised cap.
  process.stdout.write(JSON.stringify(sum));
  if (sum.failed > 0) {
    console.error(`campaign failed: ${sum.failed} of ${sum.totalCases} cases failed`);
    process.exitCode = 1;
  }
  return sum;
}

/**
 * Execute one fleet scenario deterministically and emit its bounded,
 * content-free receipt as canonical JSON bytes. Identical scenario bytes
 * always produce identical output bytes on every run.
 */
export async function cmdFleetRun(scenarioPath, opts = {}) {
  const data = await readFile(resolve(scenarioPath), 'utf8');
  const scenario = JSON.parse(data);
  const receipt = runScenario(scenario);
  const bytes = Buffer.from(JSON.stringify(receipt), 'utf8');
  if (opts.out) {
    await writeFile(resolve(opts.out), bytes);
    console.error(`fleet receipt written: ${resolve(opts.out)} (${bytes.length} bytes)`);
  } else {
    process.stdout.write(bytes);
  }
  const failed = receipt.violations.length > 0;
  if (failed) {
    console.error(`fleet scenario violations: ${receipt.violations.join('; ')}`);
    process.exitCode = 1;
  }
  return receipt;
}
