/**
 * Strict, bounded campaign-manifest schema and validation.
 * No third-party deps. Validates plain JS objects.
 *
 * Campaign manifest shape (R1):
 * {
 *   schemaVersion: "1.0.0",
 *   campaignId: "<bounded id>",
 *   createdAt: "<ISO-8601 UTC>",
 *   harnessVersion: "3.3.0",
 *   product: { tarballSha256: "<64 hex>", version?: string },
 *   fixtures: [{ path, sha256, commit, optional digest }],
 *   cases: [{ id, fixture, prompt, timeoutMs?, expectedArtifacts? }],
 *   limits: { maxCases, maxBytes, timeoutMs }
 * }
 * All strings bounded. No extra top-level keys allowed beyond known set.
 * Paths must be safe (relative, no traversal).
 */

const SCHEMA_VERSION = '1.0.0';
const HARNESS_VERSION = '3.3.0';

const MAX_ID_LEN = 64;
const MAX_PATH_LEN = 256;
const MAX_PROMPT_LEN = 4096;
const MAX_CASES = 64;
const MAX_FIXTURES = 64;
const MAX_FIXTURE_BYTES = 1_048_576; // 1 MiB per fixture, informational bound
const MAX_TOTAL_BYTES = 4 * 1024 * 1024;
const BOUNDED_TIMEOUT_MS = 600_000; // 10 min

const RE_HEX64 = /^[a-f0-9]{64}$/;
const RE_ID = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const RE_SHA = RE_HEX64;
const RE_COMMIT = /^[a-f0-9]{40}$/;
const RE_VERSION = /^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?$/;

export const BOUNDS = {
  SCHEMA_VERSION,
  HARNESS_VERSION,
  MAX_ID_LEN,
  MAX_PATH_LEN,
  MAX_PROMPT_LEN,
  MAX_CASES,
  MAX_FIXTURES,
  MAX_TOTAL_BYTES,
  BOUNDED_TIMEOUT_MS,
};

export function validateManifest(obj) {
  const errors = [];
  const add = (p, m) => errors.push(`${p}: ${m}`);

  if (!isPlainObject(obj)) {
    return { ok: false, errors: ['root: must be an object'], value: null };
  }

  const allowedTop = new Set(['schemaVersion','campaignId','createdAt','harnessVersion','product','fixtures','cases','limits','description']);
  for (const k of Object.keys(obj)) {
    if (!allowedTop.has(k)) add(k, 'unknown field');
  }

  // schemaVersion
  if (obj.schemaVersion !== SCHEMA_VERSION) add('schemaVersion', `must be "${SCHEMA_VERSION}"`);
  // campaignId
  if (!isString(obj.campaignId) || !RE_ID.test(obj.campaignId)) add('campaignId', 'must match /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/');
  else if (obj.campaignId.length > MAX_ID_LEN) add('campaignId', 'too long');
  // createdAt
  if (!isString(obj.createdAt) || !isValidISO8601(obj.createdAt)) add('createdAt', 'must be ISO-8601 UTC (e.g., 2026-08-21T00:00:00.000Z)');
  // harnessVersion
  if (obj.harnessVersion !== HARNESS_VERSION) add('harnessVersion', `must be "${HARNESS_VERSION}"`);
  // description optional
  if (obj.description !== undefined) {
    if (!isString(obj.description) || obj.description.length > 512) add('description', 'must be string <=512 chars');
  }
  // product
  if (!isPlainObject(obj.product)) add('product', 'must be object');
  else {
    if (!isString(obj.product.tarballSha256) || !RE_SHA.test(obj.product.tarballSha256)) add('product.tarballSha256','must be 64-char lowercase hex sha256');
    if (obj.product.version !== undefined && (!isString(obj.product.version) || !RE_VERSION.test(obj.product.version))) add('product.version','must be semver');
    for (const k of Object.keys(obj.product)) if (!['tarballSha256','version'].includes(k)) add(`product.${k}`,'unknown field');
  }

  // fixtures
  if (!Array.isArray(obj.fixtures)) add('fixtures','must be array');
  else {
    if (obj.fixtures.length > MAX_FIXTURES) add('fixtures','too many entries');
    if (obj.fixtures.length === 0) add('fixtures','must have at least one entry');
    const seen = new Set();
    for (let i=0;i<obj.fixtures.length;i++) {
      const f = obj.fixtures[i];
      const p = `fixtures[${i}]`;
      if (!isPlainObject(f)) { add(p,'must be object'); continue; }
      for (const k of Object.keys(f)) if (!['path','sha256','commit','bytes','digest'].includes(k)) add(`${p}.${k}`,'unknown field');
      if (!isString(f.path) || f.path.length === 0 || f.path.length > MAX_PATH_LEN) add(`${p}.path`,'must be 1..256 chars');
      else if (!isSafeRelativePath(f.path)) add(`${p}.path`,'must be safe relative path (no absolute, no .., no empty segments)');
      if (!isString(f.sha256) || !RE_SHA.test(f.sha256)) add(`${p}.sha256`,'must be 64-char hex');
      if (!isString(f.commit) || !RE_COMMIT.test(f.commit)) add(`${p}.commit`,'must be 40-char lowercase hex commit');
      if (f.bytes !== undefined && (!Number.isInteger(f.bytes) || f.bytes < 0 || f.bytes > MAX_FIXTURE_BYTES)) add(`${p}.bytes`,'must be integer 0..1048576');
      if (f.digest !== undefined && (!isString(f.digest) || !RE_SHA.test(f.digest))) add(`${p}.digest`,'must be 64-char hex if present');
      if (f.path && seen.has(f.path)) add(`${p}.path`,'duplicate fixture path');
      if (f.path) seen.add(f.path);
    }
  }

  // cases
  if (!Array.isArray(obj.cases)) add('cases','must be array');
  else {
    if (obj.cases.length === 0) add('cases','must have at least one case');
    if (obj.cases.length > MAX_CASES) add('cases','too many entries');
    const seenIds = new Set();
    const fixturePaths = Array.isArray(obj.fixtures) ? new Set(obj.fixtures.map(x=>x?.path).filter(Boolean)) : new Set();
    for (let i=0;i<obj.cases.length;i++) {
      const c = obj.cases[i];
      const p = `cases[${i}]`;
      if (!isPlainObject(c)) { add(p,'must be object'); continue; }
      for (const k of Object.keys(c)) if (!['id','fixture','prompt','timeoutMs','expectedArtifacts'].includes(k)) add(`${p}.${k}`,'unknown field');
      if (!isString(c.id) || !RE_ID.test(c.id)) add(`${p}.id`,'must match id pattern');
      else if (seenIds.has(c.id)) add(`${p}.id`,'duplicate case id');
      else seenIds.add(c.id);
      if (!isString(c.fixture) || !isSafeRelativePath(c.fixture)) add(`${p}.fixture`,'must be safe relative path');
      else if (fixturePaths.size && !fixturePaths.has(c.fixture)) add(`${p}.fixture`,'must reference a declared fixture path');
      if (!isString(c.prompt) || c.prompt.length === 0 || c.prompt.length > MAX_PROMPT_LEN) add(`${p}.prompt`,'must be 1..4096 chars');
      if (c.timeoutMs !== undefined && (!Number.isInteger(c.timeoutMs) || c.timeoutMs <= 0 || c.timeoutMs > BOUNDED_TIMEOUT_MS)) add(`${p}.timeoutMs`,'must be integer 1..600000');
      if (c.expectedArtifacts !== undefined) {
        if (!Array.isArray(c.expectedArtifacts)) add(`${p}.expectedArtifacts`,'must be array');
        else {
          if (c.expectedArtifacts.length > 16) add(`${p}.expectedArtifacts`,'too many');
          for (let j=0;j<c.expectedArtifacts.length;j++) {
            const ea = c.expectedArtifacts[j];
            if (!isString(ea) || !isSafeRelativePath(ea)) add(`${p}.expectedArtifacts[${j}]`,'must be safe relative path');
          }
        }
      }
    }
  }

  // limits optional but if present must be bounded
  if (obj.limits !== undefined) {
    if (!isPlainObject(obj.limits)) add('limits','must be object');
    else {
      for (const k of Object.keys(obj.limits)) if (!['maxCases','maxBytes','timeoutMs'].includes(k)) add(`limits.${k}`,'unknown field');
      if (obj.limits.maxCases !== undefined && (!Number.isInteger(obj.limits.maxCases) || obj.limits.maxCases <=0 || obj.limits.maxCases > MAX_CASES)) add('limits.maxCases','must be integer 1..64');
      if (obj.limits.maxBytes !== undefined && (!Number.isInteger(obj.limits.maxBytes) || obj.limits.maxBytes <=0 || obj.limits.maxBytes > MAX_TOTAL_BYTES)) add('limits.maxBytes','must be integer 1..4194304');
      if (obj.limits.timeoutMs !== undefined && (!Number.isInteger(obj.limits.timeoutMs) || obj.limits.timeoutMs <=0 || obj.limits.timeoutMs > BOUNDED_TIMEOUT_MS)) add('limits.timeoutMs','must be integer 1..600000');
    }
  }

  // cross-check limits vs actual lengths
  if (isPlainObject(obj.limits) && Array.isArray(obj.cases) && obj.limits.maxCases !== undefined && obj.cases.length > obj.limits.maxCases) {
    add('cases','exceeds limits.maxCases');
  }

  const ok = errors.length === 0;
  return { ok, errors, value: ok ? obj : null };
}

export function assertValidManifest(obj) {
  const r = validateManifest(obj);
  if (!r.ok) {
    const e = new Error(`manifest validation failed:\n - ${r.errors.join('\n - ')}`);
    e.errors = r.errors;
    throw e;
  }
  return r.value;
}

// helpers

function isPlainObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype; }
function isString(v) { return typeof v === 'string'; }

function isValidISO8601(s) {
  // Must be parseable and UTC Z, and round-trip via Date to ensure sanity; also enforce bounds
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(s)) return false;
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) return false;
  // year bounds
  if (d.getUTCFullYear() < 2020 || d.getUTCFullYear() > 2100) return false;
  const normalized = s.includes('.')
    ? s.replace(/\.(\d{1,3})Z$/, (_, fraction) => `.${fraction.padEnd(3, '0')}Z`)
    : s.replace(/Z$/, '.000Z');
  return d.toISOString() === normalized;
}

export function isSafeRelativePath(p) {
  if (typeof p !== 'string' || p.length === 0 || p.length > MAX_PATH_LEN) return false;
  if (p.startsWith('/') || p.startsWith('\\')) return false;
  if (p.includes('\0')) return false;
  // normalize forward slashes
  const parts = p.split('/');
  for (const seg of parts) {
    if (seg === '' || seg === '.' || seg === '..') return false;
    if (seg.includes('\\')) return false;
    // no control chars
    if (/[\x00-\x1f\x7f]/.test(seg)) return false;
  }
  // no traversal after join
  if (p.includes('..')) return false;
  return true;
}
