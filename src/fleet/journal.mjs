/**
 * Content-free bounded event journal for the mock provider fleet (E03).
 *
 * The fleet models provider transport behavior deterministically so that every
 * transport state can be reproduced without live providers. Journals hold
 * lifecycle evidence only: identifiers, counters, states, and byte counts.
 * Prompt text, model output, credentials, and other content are rejected at
 * the record boundary, mirroring the E01 redact-safe, bounded-output rules.
 *
 * Determinism: event sequence numbers are assigned in processing order, all
 * identifiers are derived from canonical SHA-256 (never random), and digests
 * are computed over canonical JSON. No wall-clock reads occur in this module.
 */

import { createHash } from 'node:crypto';
import { canonicalize } from '../manifest/canonicalize.mjs';

export const MAX_JOURNAL_EVENTS = 4096;
export const MAX_FIELD_NAME_LEN = 64;
export const MAX_FIELD_STR_LEN = 512;
export const JOURNAL_DIGEST_LEN = 32;

/** Field names that would carry unbounded provider/user content. */
const FORBIDDEN_FIELDS = new Set([
  'prompt', 'response', 'text', 'content', 'output', 'message', 'body',
  'secret', 'token', 'password', 'credential', 'argv', 'env',
]);

export const EVENT_KINDS = Object.freeze([
  'dispatch_intent', 'dispatch_ack', 'dispatch_uncertain', 'dispatch_rejected',
  'session_opened', 'progress', 'attention', 'reply', 'reply_rejected',
  'terminal', 'terminal_late', 'callback', 'callback_duplicate',
  'identity_mutated', 'reconcile', 'cancel_requested', 'cancel_confirmed',
  'cancel_unconfirmed', 'link_down', 'link_up', 'event_dropped', 'redeliver',
  'snapshot', 'restored', 'fallback_rejected', 'fallback_applied',
  'deadline_expired',
]);

const KIND_SET = new Set(EVENT_KINDS);
const FIELD_NAME_RE = /^[a-zA-Z][a-zA-Z0-9_]{0,63}$/;

/** Deterministic identifier derived from canonical parts (never random). */
export function deriveId(prefix, parts) {
  const canonical = canonicalize(parts);
  const hex = createHash('sha256').update(canonical).digest('hex');
  return `${prefix}-${hex.slice(0, 16)}`;
}

/** SHA-256 of canonical bytes, full hex. */
export function canonicalDigest(value) {
  return createHash('sha256').update(canonicalize(value)).digest('hex');
}

function redactString(s) {
  return s
    .replace(/-----BEGIN ([^-]+)-----[\s\S]*?-----END \1-----/g, '[REDACTED-BLOCK]')
    .replace(/[A-Za-z0-9+/]{60,}={0,2}/g, '[REDACTED-B64]')
    .replace(/\bauthorization\s*:\s*(?:bearer|basic)\s+[^\r\n]*/giu, 'authorization=[REDACTED]')
    .replace(/\b(api[_-]?key|token|secret|password)\s*[:=]\s*[^\r\n]*/giu, '$1=[REDACTED]');
}

function checkFieldName(name, kind) {
  if (typeof name !== 'string' || !FIELD_NAME_RE.test(name)) {
    throw new Error(`journal: invalid field name for ${kind}`);
  }
  if (name.length > MAX_FIELD_NAME_LEN) throw new Error(`journal: field name too long for ${kind}`);
  if (FORBIDDEN_FIELDS.has(name)) throw new Error(`journal: content-bearing field "${name}" rejected for ${kind}`);
}

function checkFieldValue(name, value, kind) {
  const t = typeof value;
  if (value === null) return null;
  if (t === 'boolean') return value;
  if (t === 'number') {
    if (!Number.isInteger(value) || value < 0 || value > Number.MAX_SAFE_INTEGER) {
      throw new Error(`journal: field ${name} must be a non-negative safe integer for ${kind}`);
    }
    return value;
  }
  if (t === 'string') {
    const redacted = redactString(value);
    const bytes = Buffer.byteLength(redacted, 'utf8');
    if (bytes > MAX_FIELD_STR_LEN) {
      throw new Error(`journal: field ${name} exceeds ${MAX_FIELD_STR_LEN} bytes for ${kind}`);
    }
    return redacted;
  }
  throw new Error(`journal: field ${name} has unsupported type ${t} for ${kind}`);
}

/**
 * Append-only, content-free, bounded journal.
 * Recording fails closed once the event bound is reached.
 */
export class FleetJournal {
  constructor({ maxEvents = MAX_JOURNAL_EVENTS } = {}) {
    if (!Number.isInteger(maxEvents) || maxEvents <= 0 || maxEvents > MAX_JOURNAL_EVENTS) {
      throw new Error(`journal: maxEvents must be integer 1..${MAX_JOURNAL_EVENTS}`);
    }
    this.maxEvents = maxEvents;
    this.entries = [];
    this.nextSeq = 1;
  }

  get size() {
    return this.entries.length;
  }

  /**
   * Record one content-free event. `fields` values must be bounded scalars;
   * `at` is the optional virtual timestamp supplied by the scenario runner.
   */
  record(kind, fields = {}, at = undefined) {
    if (!KIND_SET.has(kind)) throw new Error(`journal: unknown event kind ${kind}`);
    if (this.entries.length >= this.maxEvents) {
      throw new Error(`journal: event bound ${this.maxEvents} reached`);
    }
    if (fields === null || typeof fields !== 'object' || Array.isArray(fields)) {
      throw new Error(`journal: fields must be an object for ${kind}`);
    }
    const clean = {};
    for (const name of Object.keys(fields)) {
      checkFieldName(name, kind);
      const value = checkFieldValue(name, fields[name], kind);
      if (value !== null) clean[name] = value;
    }
    const event = { seq: this.nextSeq++, kind, ...clean };
    if (at !== undefined) {
      if (!Number.isInteger(at) || at < 0) throw new Error(`journal: at must be a non-negative integer`);
      event.at = at;
    }
    this.entries.push(event);
    return event;
  }

  /** Deterministic digest over the full canonical event log. */
  digest() {
    return createHash('sha256')
      .update(canonicalize(this.entries))
      .digest('hex')
      .slice(0, JOURNAL_DIGEST_LEN);
  }

  /** Bounded projection for receipts: counts per kind plus the log digest. */
  projection() {
    const counts = {};
    for (const event of this.entries) counts[event.kind] = (counts[event.kind] || 0) + 1;
    return { count: this.entries.length, digest: this.digest(), kinds: counts };
  }
}

/** Strict unknown-key rejection shared by fleet schemas and op payloads. */
export function checkKeys(obj, allowed, label) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error(`${label}: must be an object`);
  }
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) throw new Error(`${label}: unknown field "${key}"`);
  }
}

/** Validate a bounded identifier (scenario/assignment/question/callback ids). */
export function checkId(value, label, maxLen = 64) {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(value) || value.length > maxLen) {
    throw new Error(`${label}: must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ (max ${maxLen})`);
  }
  return value;
}

/**
 * Validate a bounded git branch name for the cloud transport spec:
 * bounded length, no traversal, no double slashes, no .lock suffix.
 */
export function checkBranch(value, label, maxLen = 100) {
  if (
    typeof value !== 'string'
    || !/^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,99}$/.test(value)
    || value.length > maxLen
    || value.includes('..')
    || value.includes('//')
    || value.endsWith('.lock')
    || value.endsWith('/')
  ) {
    throw new Error(`${label}: must be a safe bounded branch name (max ${maxLen})`);
  }
  return value;
}

/** Validate a 40-character lowercase hex SHA (git base/head identity). */
export function checkSha40(value, label) {
  if (typeof value !== 'string' || !/^[a-f0-9]{40}$/.test(value)) {
    throw new Error(`${label}: must be 40-char lowercase hex`);
  }
  return value;
}

/** Validate a non-negative bounded integer. */
export function checkNonNegativeInt(value, label, max = 1_048_576) {
  if (!Number.isInteger(value) || value < 0 || value > max) {
    throw new Error(`${label}: must be integer 0..${max}`);
  }
  return value;
}
