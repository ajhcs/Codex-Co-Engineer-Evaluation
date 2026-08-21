import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { assertValidManifest } from '../manifest/schema.mjs';
import { canonicalize } from '../manifest/canonicalize.mjs';
import { generateEd25519KeyPair, signManifest, verifySignedManifest } from '../manifest/signing.mjs';
import { sha256File } from '../harness/provenance.mjs';
import { runCampaign } from '../harness/blackbox.mjs';

export async function cmdValidate(manifestPath) {
  const data = await readFile(resolve(manifestPath), 'utf8');
  const obj = JSON.parse(data);
  const manifest = obj.manifest ? obj.manifest : obj;
  assertValidManifest(manifest);
  const bytes = canonicalize(manifest);
  console.log(`valid: ${manifest.campaignId} (${bytes.length} bytes canonical)`);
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
  const kp = generateEd25519KeyPair();
  if (outPrivate) await writeFile(resolve(outPrivate), kp.privatePem, { mode: 0o600 });
  if (outPublic) await writeFile(resolve(outPublic), kp.publicPem);
  console.log(`keyId: ${kp.keyId}`);
  if (!outPrivate) console.log(kp.privatePem);
  if (!outPublic) console.log(kp.publicPem);
  return kp;
}

export async function cmdSign(manifestPath, privatePemPath, outPath) {
  const data = await readFile(resolve(manifestPath), 'utf8');
  const obj = JSON.parse(data);
  const manifest = obj.manifest ? obj.manifest : obj;
  assertValidManifest(manifest);
  const privatePem = await readFile(resolve(privatePemPath), 'utf8');
  const envelope = signManifest(manifest, privatePem);
  const json = JSON.stringify(envelope, null, 2) + '\n';
  if (outPath) await writeFile(resolve(outPath), json);
  else process.stdout.write(json);
  console.log(`signed with keyId ${envelope.signatures[0].keyId}`);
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
  console.log(JSON.stringify(sum, null, 2));
  return sum;
}
