/**
 * Cryptographic signing and verification of campaign manifests.
 * Uses Node built-ins only (node:crypto). Ed25519.
 * Owner supplies keys; no committed secrets.
 * Signs canonicalized bytes (deterministic JSON).
 *
 * Key format: PEM strings (Ed25519 private/public). keyId is fingerprint.
 * Envelope: { manifest, signatures: [{ keyId, algorithm: "ed25519", signature: "<base64>" }] }
 */

import { createPrivateKey, createPublicKey, sign, verify, generateKeyPairSync, createHash } from 'node:crypto';
import { canonicalize } from './canonicalize.mjs';

const ALGORITHM = 'ed25519';
const MAX_SIGNATURES = 8;
const B64_MAX_LEN = 512;

export function generateEd25519KeyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' });
  const keyId = fingerprint(publicPem);
  return { keyId, privatePem, publicPem, algorithm: ALGORITHM };
}

export function fingerprint(publicPem) {
  const key = createPublicKey(publicPem);
  const der = key.export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(der).digest('hex').slice(0, 16);
}

export function signManifest(manifestObj, privatePem, keyId) {
  if (!privatePem || typeof privatePem !== 'string') throw new Error('signManifest: privatePem required');
  const bytes = canonicalize(manifestObj);
  const key = createPrivateKey(privatePem);
  const sig = sign(null, bytes, key);
  const signatureB64 = sig.toString('base64');
  if (signatureB64.length > B64_MAX_LEN) throw new Error('signature too large');
  const kid = keyId || fingerprintFromPrivate(privatePem);
  return {
    manifest: manifestObj,
    signatures: [{ keyId: kid, algorithm: ALGORITHM, signature: signatureB64 }],
  };
}

export function verifySignedManifest(envelope, trustedKeys) {
  const errors = [];
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    return { ok: false, errors: ['envelope must be object'] };
  }
  const { manifest, signatures } = envelope;
  if (manifest === undefined) errors.push('missing manifest');
  if (!Array.isArray(signatures) || signatures.length === 0) errors.push('signatures must be non-empty array');
  else if (signatures.length > MAX_SIGNATURES) errors.push('too many signatures');
  if (errors.length) return { ok: false, errors };

  let bytes;
  try { bytes = canonicalize(manifest); } catch (e) { return { ok: false, errors: [e.message] }; }

  const trusted = normalizeTrusted(trustedKeys);
  if (trusted.size === 0) return { ok: false, errors: ['no trusted keys provided'] };

  let verified = 0;
  const sigErrors = [];
  for (let i = 0; i < signatures.length; i++) {
    const s = signatures[i];
    if (!s || typeof s !== 'object') { sigErrors.push(`signatures[${i}]: must be object`); continue; }
    if (s.algorithm !== ALGORITHM) { sigErrors.push(`signatures[${i}].algorithm: must be "${ALGORITHM}"`); continue; }
    if (!s.keyId || typeof s.keyId !== 'string' || s.keyId.length > 64) { sigErrors.push(`signatures[${i}].keyId: invalid`); continue; }
    if (!s.signature || typeof s.signature !== 'string' || s.signature.length > B64_MAX_LEN) { sigErrors.push(`signatures[${i}].signature: invalid`); continue; }
    const pubPem = trusted.get(s.keyId);
    if (!pubPem) { sigErrors.push(`signatures[${i}].keyId: unknown key "${s.keyId}"`); continue; }
    let sigBytes;
    try { sigBytes = Buffer.from(s.signature, 'base64'); } catch { sigErrors.push(`signatures[${i}].signature: not base64`); continue; }
    if (sigBytes.length === 0 || sigBytes.length > 256) { sigErrors.push(`signatures[${i}].signature: bad length`); continue; }
    let ok = false;
    try {
      const pubKey = createPublicKey(pubPem);
      ok = verify(null, bytes, pubKey, sigBytes);
    } catch (e) {
      sigErrors.push(`signatures[${i}]: verify error: ${e.message}`);
      continue;
    }
    if (!ok) sigErrors.push(`signatures[${i}]: signature does not verify`);
    else verified++;
  }

  if (verified === 0) return { ok: false, errors: sigErrors.length ? sigErrors : ['no valid signature'] };
  if (sigErrors.length) return { ok: false, errors: sigErrors };
  return { ok: true, errors: [] };
}

export function assertVerified(envelope, trustedKeys) {
  const r = verifySignedManifest(envelope, trustedKeys);
  if (!r.ok) {
    const e = new Error(`signature verification failed:\n - ${r.errors.join('\n - ')}`);
    e.errors = r.errors;
    throw e;
  }
  return envelope.manifest;
}

function normalizeTrusted(input) {
  const m = new Map();
  if (!input) return m;
  if (input instanceof Map) { for (const [k,v] of input) m.set(k, v); return m; }
  if (typeof input === 'object' && !Array.isArray(input)) {
    for (const [k, v] of Object.entries(input)) m.set(k, v);
    return m;
  }
  return m;
}

function fingerprintFromPrivate(privatePem) {
  const priv = createPrivateKey(privatePem);
  const pub = createPublicKey(priv);
  const der = pub.export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(der).digest('hex').slice(0, 16);
}
