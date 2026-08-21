/**
 * Deterministic canonicalization for campaign manifests.
 * Sorts object keys lexicographically recursively, preserves array order,
 * produces UTF-8 JSON without whitespace, with bounded output.
 * Uses only Node built-ins.
 */

const MAX_CANONICAL_BYTES = 64 * 1024; // 64 KiB bound
const MAX_DEPTH = 32;
const MAX_KEYS = 256;

export function canonicalize(value) {
  const sorted = sortValue(value, 0);
  const json = JSON.stringify(sorted);
  if (json === undefined) {
    throw new Error('canonicalize: value is not JSON-serializable');
  }
  const bytes = Buffer.from(json, 'utf8');
  if (bytes.length > MAX_CANONICAL_BYTES) {
    throw new Error(`canonicalize: output exceeds ${MAX_CANONICAL_BYTES} bytes (${bytes.length})`);
  }
  return bytes;
}

export function canonicalJsonString(value) {
  return canonicalize(value).toString('utf8');
}

export function parseCanonical(bytesOrString) {
  const str = typeof bytesOrString === 'string' ? bytesOrString : Buffer.from(bytesOrString).toString('utf8');
  return JSON.parse(str);
}

function sortValue(value, depth) {
  if (depth > MAX_DEPTH) throw new Error('canonicalize: exceeds max depth');
  if (value === null) return null;
  const t = typeof value;
  if (t === 'string' || t === 'number' || t === 'boolean') {
    if (t === 'number' && !Number.isFinite(value)) throw new Error('canonicalize: non-finite number');
    return value;
  }
  if (Array.isArray(value)) {
    if (value.length > 256) throw new Error('canonicalize: array too large');
    return value.map((v) => sortValue(v, depth + 1));
  }
  if (t === 'object') {
    const keys = Object.keys(value);
    if (keys.length > MAX_KEYS) throw new Error('canonicalize: too many keys');
    keys.sort();
    const out = {};
    for (const k of keys) {
      const v = value[k];
      if (v === undefined) continue; // JSON omits undefined
      if (typeof v === 'function' || typeof v === 'symbol') throw new Error('canonicalize: unsupported value type');
      out[k] = sortValue(v, depth + 1);
    }
    return out;
  }
  throw new Error(`canonicalize: unsupported type ${t}`);
}
