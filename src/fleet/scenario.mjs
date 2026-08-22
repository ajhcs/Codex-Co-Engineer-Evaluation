/**
 * Deterministic fleet scenarios: strict schema, virtual-clock runner, and
 * bounded content-free receipts (E03).
 *
 * A scenario declares 1–8 assignments (one transport each) and a bounded,
 * ordered step script. Steps drive platform-originated operations (dispatch,
 * reply, cancel, restart, fallback) and inject provider-originated or
 * environmental events (attention, progress, terminal, callback, identity
 * drift) at exact virtual times. Deterministic disconnect controls are plain
 * steps (`disconnect` / `reconnect` targeting one or all assignments), so a
 * scenario reproduces every transport state byte-for-byte without live
 * providers, wall-clock time, or randomness.
 *
 * The runner is the fault-injection oracle: deadlines expire on the virtual
 * clock, silence is detected as zero provider events since dispatch, late
 * terminals are recorded after settle, duplicate callbacks de-duplicate, and
 * wake reasons separate actionable attention from suppressed routine
 * progress. The receipt is content-free, canonical-JSON, capped at the
 * 64 KiB canonicalization bound, and identical across runs for identical
 * scenario bytes.
 */

import { canonicalize } from '../manifest/canonicalize.mjs';
import { VirtualClock, MAX_VIRTUAL_SPAN_MS } from './clock.mjs';
import {
  FleetJournal,
  canonicalDigest,
  checkBranch,
  checkId,
  checkNonNegativeInt,
  checkSha40,
} from './journal.mjs';
import {
  IDENTITY_FIELDS,
  TERMINAL_OUTCOMES,
  TRANSPORT_KINDS,
  createTransport,
  restoreTransport,
} from './transports.mjs';

export const FLEET_VERSION = '3.3.0';
export const SCENARIO_SCHEMA_VERSION = '1.0.0';
export const RECEIPT_SCHEMA = 'codex-co-engineer-eval.fleet-receipt.v1';
export const RECEIPT_VERSION = '1.0.0';
export const MAX_ASSIGNMENTS = 8;
export const MAX_STEPS = 256;
export const MAX_DEADLINE_MS = 600_000;
export const DEFAULT_HORIZON_MS = 300_000;
export const MAX_HORIZON_MS = MAX_VIRTUAL_SPAN_MS;
export const MAX_BYTES_FIELD = 1_048_576;

const OPS = Object.freeze([
  'dispatch', 'progress', 'attention', 'reply', 'terminal', 'callback',
  'mutate', 'reconcile', 'cancel', 'disconnect', 'reconnect', 'restart',
  'fallback',
]);

const OP_KEYS = Object.freeze({
  dispatch: ['assignmentId', 'severAfterIntent'],
  progress: ['assignmentId', 'bytes'],
  attention: ['assignmentId', 'questionId'],
  reply: ['assignmentId', 'questionId', 'responseBytes'],
  terminal: ['assignmentId', 'outcome'],
  callback: ['assignmentId', 'callbackId', 'headSha'],
  mutate: ['assignmentId', 'field'],
  reconcile: ['assignmentId'],
  cancel: ['assignmentId', 'loseConfirmation'],
  disconnect: ['target'],
  reconnect: ['target'],
  restart: [],
  fallback: ['assignmentId', 'toTransport', 'cloud'],
});

const CLOUD_ONLY_OPS = new Set(['callback', 'mutate', 'reconcile']);

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
    && Object.getPrototypeOf(v) === Object.prototype;
}

function isIsoUtc(s) {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(s)) return false;
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) return false;
  const normalized = s.includes('.')
    ? s.replace(/\.(\d{1,3})Z$/, (_, f) => `.${f.padEnd(3, '0')}Z`)
    : s.replace(/Z$/, '.000Z');
  return d.toISOString() === normalized;
}

/** Strict scenario validation in the E01 manifest style. */
export function validateScenario(obj) {
  const errors = [];
  const add = (p, m) => errors.push(`${p}: ${m}`);
  if (!isPlainObject(obj)) return { ok: false, errors: ['root: must be an object'], value: null };

  const allowedTop = ['schemaVersion', 'scenarioId', 'createdAt', 'fleetVersion', 'description', 'assignments', 'steps', 'limits'];
  for (const k of Object.keys(obj)) {
    if (!allowedTop.includes(k)) add(k, 'unknown field');
  }
  if (obj.schemaVersion !== SCENARIO_SCHEMA_VERSION) add('schemaVersion', `must be "${SCENARIO_SCHEMA_VERSION}"`);
  if (typeof obj.scenarioId !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(obj.scenarioId)) {
    add('scenarioId', 'must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$');
  }
  if (typeof obj.createdAt !== 'string' || !isIsoUtc(obj.createdAt)) {
    add('createdAt', 'must be ISO-8601 UTC (e.g., 2026-08-21T00:00:00.000Z)');
  }
  if (obj.fleetVersion !== FLEET_VERSION) add('fleetVersion', `must be "${FLEET_VERSION}"`);
  if (obj.description !== undefined && (typeof obj.description !== 'string' || obj.description.length > 512)) {
    add('description', 'must be string <=512 chars');
  }

  const assignmentIds = new Set();
  if (!Array.isArray(obj.assignments)) add('assignments', 'must be array');
  else {
    if (obj.assignments.length === 0) add('assignments', 'must have at least one entry');
    if (obj.assignments.length > MAX_ASSIGNMENTS) add('assignments', `too many entries (max ${MAX_ASSIGNMENTS})`);
    for (let i = 0; i < obj.assignments.length; i++) {
      const a = obj.assignments[i];
      const p = `assignments[${i}]`;
      if (!isPlainObject(a)) { add(p, 'must be object'); continue; }
      for (const k of Object.keys(a)) {
        if (!['assignmentId', 'transport', 'deadlineMs', 'cloud'].includes(k)) add(`${p}.${k}`, 'unknown field');
      }
      if (typeof a.assignmentId !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(a.assignmentId)) {
        add(`${p}.assignmentId`, 'must match id pattern');
      } else if (assignmentIds.has(a.assignmentId)) {
        add(`${p}.assignmentId`, 'duplicate assignment id');
      } else assignmentIds.add(a.assignmentId);
      if (!TRANSPORT_KINDS.includes(a.transport)) {
        add(`${p}.transport`, `must be one of ${TRANSPORT_KINDS.join('|')}`);
      }
      if (!Number.isInteger(a.deadlineMs) || a.deadlineMs <= 0 || a.deadlineMs > MAX_DEADLINE_MS) {
        add(`${p}.deadlineMs`, `must be integer 1..${MAX_DEADLINE_MS}`);
      }
      if (a.transport === 'cloud') {
        if (!isPlainObject(a.cloud)) add(`${p}.cloud`, 'required for cloud transport');
        else {
          for (const k of Object.keys(a.cloud)) {
            if (!['branch', 'baseSha', 'pushed'].includes(k)) add(`${p}.cloud.${k}`, 'unknown field');
          }
          try { checkBranch(a.cloud.branch, `${p}.cloud.branch`); } catch (e) { add(`${p}.cloud.branch`, e.message.replace('spec.cloud.branch: ', '')); }
          try { checkSha40(a.cloud.baseSha, `${p}.cloud.baseSha`); } catch (e) { add(`${p}.cloud.baseSha`, 'must be 40-char lowercase hex'); }
          if (a.cloud.pushed !== undefined && typeof a.cloud.pushed !== 'boolean') add(`${p}.cloud.pushed`, 'must be boolean');
        }
      } else if (a.cloud !== undefined) {
        add(`${p}.cloud`, 'only allowed for cloud transport');
      }
    }
  }

  if (!Array.isArray(obj.steps)) add('steps', 'must be array');
  else {
    if (obj.steps.length > MAX_STEPS) add('steps', `too many steps (max ${MAX_STEPS})`);
    for (let i = 0; i < obj.steps.length; i++) {
      const s = obj.steps[i];
      const p = `steps[${i}]`;
      if (!isPlainObject(s)) { add(p, 'must be object'); continue; }
      const allowed = s.op && OP_KEYS[s.op] ? ['at', 'op', ...OP_KEYS[s.op]] : ['at', 'op'];
      for (const k of Object.keys(s)) {
        if (!allowed.includes(k)) add(`${p}.${k}`, s.op && OP_KEYS[s.op] ? 'unknown field' : `unknown field or op`);
      }
      if (!Number.isInteger(s.at) || s.at < 0) add(`${p}.at`, 'must be a non-negative integer (virtual ms)');
      else if (isPlainObject(obj.limits) && Number.isInteger(obj.limits.horizonMs) && s.at > obj.limits.horizonMs) {
        add(`${p}.at`, `must not exceed limits.horizonMs`);
      }
      if (!OPS.includes(s.op)) { add(`${p}.op`, `must be one of ${OPS.join('|')}`); continue; }
      if (s.op === 'restart') {
        if (s.assignmentId !== undefined) add(`${p}.assignmentId`, 'restart applies to all assignments');
        continue;
      }
      if (s.op !== 'disconnect' && s.op !== 'reconnect') {
        // disconnect/reconnect target one or all assignments via `target`.
        if (typeof s.assignmentId !== 'string' || !assignmentIds.has(s.assignmentId)) {
          add(`${p}.assignmentId`, 'must reference a declared assignment');
        }
      }
      if (s.op === 'fallback') {
        if (!TRANSPORT_KINDS.includes(s.toTransport)) {
          add(`${p}.toTransport`, `must be one of ${TRANSPORT_KINDS.join('|')}`);
        }
        // Switching a lane to cloud requires the cloud identity up front;
        // there is no implicit workspace to inherit.
        const wantsCloud = s.toTransport === 'cloud';
        if (wantsCloud && !isPlainObject(s.cloud)) add(`${p}.cloud`, 'required when toTransport is cloud');
        if (!wantsCloud && s.cloud !== undefined) add(`${p}.cloud`, 'only allowed when toTransport is cloud');
        if (wantsCloud && isPlainObject(s.cloud)) {
          for (const k of Object.keys(s.cloud)) {
            if (!['branch', 'baseSha', 'pushed'].includes(k)) add(`${p}.cloud.${k}`, 'unknown field');
          }
          try { checkBranch(s.cloud.branch, `${p}.cloud.branch`); } catch { add(`${p}.cloud.branch`, 'must be a safe bounded branch name'); }
          try { checkSha40(s.cloud.baseSha, `${p}.cloud.baseSha`); } catch { add(`${p}.cloud.baseSha`, 'must be 40-char lowercase hex'); }
          if (s.cloud.pushed !== undefined && typeof s.cloud.pushed !== 'boolean') add(`${p}.cloud.pushed`, 'must be boolean');
        }
      }
      if (s.op === 'disconnect' || s.op === 'reconnect') {
        const target = s.target;
        if (target !== '*' && (typeof target !== 'string' || !assignmentIds.has(target))) {
          add(`${p}.target`, `must be "*" or a declared assignment id`);
        }
      }
      if (s.op === 'terminal' && !TERMINAL_OUTCOMES.includes(s.outcome)) {
        add(`${p}.outcome`, `must be one of ${TERMINAL_OUTCOMES.join('|')}`);
      }
      if (s.op === 'mutate' && !IDENTITY_FIELDS.includes(s.field)) {
        add(`${p}.field`, `must be one of ${IDENTITY_FIELDS.join('|')}`);
      }
      if (s.op === 'progress' && s.bytes !== undefined
        && (!Number.isInteger(s.bytes) || s.bytes < 0 || s.bytes > MAX_BYTES_FIELD)) {
        add(`${p}.bytes`, `must be integer 0..${MAX_BYTES_FIELD}`);
      }
      if (s.op === 'reply' && s.responseBytes !== undefined
        && (!Number.isInteger(s.responseBytes) || s.responseBytes < 0 || s.responseBytes > MAX_BYTES_FIELD)) {
        add(`${p}.responseBytes`, `must be integer 0..${MAX_BYTES_FIELD}`);
      }
    }
  }

  if (obj.limits !== undefined) {
    if (!isPlainObject(obj.limits)) add('limits', 'must be object');
    else {
      for (const k of Object.keys(obj.limits)) {
        if (!['horizonMs', 'maxSteps'].includes(k)) add(`limits.${k}`, 'unknown field');
      }
      if (obj.limits.horizonMs !== undefined
        && (!Number.isInteger(obj.limits.horizonMs) || obj.limits.horizonMs <= 0 || obj.limits.horizonMs > MAX_HORIZON_MS)) {
        add('limits.horizonMs', `must be integer 1..${MAX_HORIZON_MS}`);
      }
      if (obj.limits.maxSteps !== undefined
        && (!Number.isInteger(obj.limits.maxSteps) || obj.limits.maxSteps <= 0 || obj.limits.maxSteps > MAX_STEPS)) {
        add('limits.maxSteps', `must be integer 1..${MAX_STEPS}`);
      }
    }
    if (isPlainObject(obj.limits) && Array.isArray(obj.steps)
      && Number.isInteger(obj.limits.maxSteps) && obj.steps.length > obj.limits.maxSteps) {
      add('steps', 'exceeds limits.maxSteps');
    }
  }

  const ok = errors.length === 0;
  return { ok, errors, value: ok ? obj : null };
}

export function assertValidScenario(obj) {
  const r = validateScenario(obj);
  if (!r.ok) {
    const e = new Error(`scenario validation failed:\n - ${r.errors.join('\n - ')}`);
    e.errors = r.errors;
    throw e;
  }
  return r.value;
}

function deadlineActive(t) {
  return t.hasPossibleDispatch()
    && t.settledOutcome === null
    && !t.dispatchUncertain
    && t.cancels.length === 0;
}

/**
 * Execute a scenario deterministically and return the bounded content-free
 * receipt. An existing journal can be supplied to continue one digest space.
 */
export function runScenario(scenario, { journal } = {}) {
  assertValidScenario(scenario);
  const fleetJournal = journal instanceof FleetJournal ? journal : new FleetJournal();
  const clock = new VirtualClock();
  const horizonMs = scenario.limits?.horizonMs ?? DEFAULT_HORIZON_MS;

  const assignments = scenario.assignments.map((a) => ({
    spec: a,
    transport: createTransport({
      kind: a.transport,
      assignmentId: a.assignmentId,
      journal: fleetJournal,
      spec: { cloud: a.cloud },
    }),
    timedOut: false,
    timedOutAt: null,
    silentTimeout: false,
    providerSwitches: 0,
    restartsSurvived: 0,
  }));
  const byId = new Map(assignments.map((a) => [a.spec.assignmentId, a]));

  const expireDeadlines = () => {
    const now = clock.now;
    for (const entry of assignments) {
      if (entry.timedOut || now < entry.spec.deadlineMs || !deadlineActive(entry.transport)) continue;
      const sinceDispatch = fleetJournal.entries.filter((e) =>
        e.assignmentId === entry.spec.assignmentId
        && (e.kind === 'progress' || e.kind === 'attention' || e.kind === 'terminal'));
      entry.timedOut = true;
      entry.timedOutAt = now;
      entry.silentTimeout = sinceDispatch.length === 0;
      fleetJournal.record('deadline_expired', {
        assignmentId: entry.spec.assignmentId,
        silent: entry.silentTimeout ? 'true' : 'false',
        wake: 'deadline',
      });
    }
  };

  const applyStep = (step) => {
    const t = byId.get(step.assignmentId)?.transport;
    switch (step.op) {
      case 'dispatch':
        t.dispatch({ severAfterIntent: step.severAfterIntent === true });
        return;
      case 'progress':
        t.deliverProgress({ bytes: step.bytes });
        return;
      case 'attention':
        t.raiseAttention({ questionId: step.questionId });
        return;
      case 'reply':
        t.sendReply({ questionId: step.questionId, responseBytes: step.responseBytes });
        return;
      case 'terminal':
        t.deliverTerminal({ outcome: step.outcome });
        return;
      case 'callback':
        t.deliverCallback({ callbackId: step.callbackId, headSha: step.headSha });
        return;
      case 'mutate':
        t.mutateIdentity({ field: step.field });
        return;
      case 'reconcile':
        t.reconcile();
        return;
      case 'cancel':
        t.requestCancel({ loseConfirmation: step.loseConfirmation === true });
        return;
      case 'disconnect': {
        const targets = step.target === '*' ? assignments : [byId.get(step.target)];
        for (const entry of targets) entry.transport.setLink(false);
        return;
      }
      case 'reconnect': {
        const targets = step.target === '*' ? assignments : [byId.get(step.target)];
        for (const entry of targets) entry.transport.reconnect();
        return;
      }
      case 'restart':
        for (const entry of assignments) {
          const snap = entry.transport.snapshot();
          entry.transport = restoreTransport(JSON.parse(JSON.stringify(snap)), {
            journal: fleetJournal,
          });
          entry.restartsSurvived += 1;
        }
        return;
      case 'fallback': {
        const entry = byId.get(step.assignmentId);
        if (entry.transport.hasPossibleDispatch()) {
          // A prompt may exist at the original provider: fallback is dead.
          fleetJournal.record('fallback_rejected', {
            assignmentId: step.assignmentId, to: step.toTransport, wake: 'none',
          });
        } else {
          // Pre-dispatch switch is deterministic user policy, not routing.
          entry.providerSwitches += 1;
          entry.transport = createTransport({
            kind: step.toTransport,
            assignmentId: step.assignmentId,
            journal: fleetJournal,
            spec: { cloud: step.cloud ?? entry.spec.cloud },
          });
          fleetJournal.record('fallback_applied', {
            assignmentId: step.assignmentId, to: step.toTransport, wake: 'none',
          });
        }
        return;
      }
      default:
        throw new Error(`runner: unsupported op ${step.op}`);
    }
  };

  const applyCheckedStep = (step) => {
    if (CLOUD_ONLY_OPS.has(step.op)) {
      const entry = byId.get(step.assignmentId);
      if (entry.spec.transport !== 'cloud') {
        throw new Error(`runner: op ${step.op} requires a cloud transport assignment`);
      }
    }
    applyStep(step);
  };

  const sortedSteps = scenario.steps
    .map((step, index) => ({ step, index }))
    .sort((a, b) => (a.step.at - b.step.at) || (a.index - b.index));

  // Advance through the union of step times and exact pending deadline
  // instants, so a deadline that fires between steps is stamped at its own
  // virtual time rather than at the next step.
  let cursor = 0;
  while (cursor < sortedSteps.length) {
    const nextStepAt = sortedSteps[cursor].step.at;
    const pendingDeadlines = assignments
      .filter((e) => !e.timedOut && e.spec.deadlineMs > clock.now && deadlineActive(e.transport))
      .map((e) => e.spec.deadlineMs)
      .sort((a, b) => a - b);
    if (pendingDeadlines.length > 0 && pendingDeadlines[0] <= nextStepAt) {
      clock.advanceTo(pendingDeadlines[0]);
      expireDeadlines();
      continue;
    }
    clock.advanceTo(nextStepAt);
    expireDeadlines();
    applyCheckedStep(sortedSteps[cursor].step);
    cursor += 1;
  }

  // Give every declared deadline a chance to expire before finalizing.
  const lastStepAt = sortedSteps.length > 0 ? sortedSteps[sortedSteps.length - 1].step.at : 0;
  const maxDeadline = Math.max(...scenario.assignments.map((a) => a.deadlineMs));
  const finalTs = Math.max(clock.now, Math.min(horizonMs, Math.max(lastStepAt, maxDeadline)));
  clock.advanceTo(finalTs);
  expireDeadlines();

  return buildReceipt({
    scenario,
    journal: fleetJournal,
    clock,
    horizonMs,
    assignments,
    stepsExecuted: sortedSteps.length,
  });
}

function wakeReasonsFor(journal, assignmentId) {
  const reasons = [];
  for (const event of journal.entries) {
    if (event.assignmentId !== assignmentId) continue;
    const wake = event.wake;
    if (wake === undefined || wake === 'none') continue;
    if (!reasons.includes(wake)) reasons.push(wake);
  }
  return reasons;
}

function invariantCounters(journal, assignments) {
  let replaysRejected = 0;
  let duplicatesSuppressed = 0;
  let lateTerminalsRecorded = 0;
  let unsupportedRepliesRejected = 0;
  let duplicateRepliesRejected = 0;
  let uncertainDispatchesPreserved = 0;
  let cancelLossesRecorded = 0;
  let disconnects = 0;
  let reconnects = 0;
  let restartsSurvived = 0;
  let fallbacksRejected = 0;
  let fallbacksApplied = 0;
  const replyRejections = {};
  for (const event of journal.entries) {
    switch (event.kind) {
      case 'dispatch_rejected':
        if (event.reason === 'replay_rejected') replaysRejected += 1;
        break;
      case 'reply_rejected':
        replyRejections[event.reason] = (replyRejections[event.reason] || 0) + 1;
        if (event.reason === 'reply_unsupported') unsupportedRepliesRejected += 1;
        if (event.reason === 'duplicate_reply') duplicateRepliesRejected += 1;
        break;
      case 'callback_duplicate':
        duplicatesSuppressed += 1;
        break;
      case 'terminal_late':
        lateTerminalsRecorded += 1;
        break;
      case 'dispatch_uncertain':
        uncertainDispatchesPreserved += 1;
        break;
      case 'cancel_unconfirmed':
        cancelLossesRecorded += 1;
        break;
      case 'link_down':
        disconnects += 1;
        break;
      case 'link_up':
        reconnects += 1;
        break;
      case 'restored':
        restartsSurvived += 1;
        break;
      case 'fallback_rejected':
        fallbacksRejected += 1;
        break;
      case 'fallback_applied':
        fallbacksApplied += 1;
        break;
      default:
        break;
    }
  }
  return {
    replaysRejected,
    fallbacksRejected,
    fallbacksApplied,
    duplicatesSuppressed,
    lateTerminalsRecorded,
    unsupportedRepliesRejected,
    duplicateRepliesRejected,
    replyRejections,
    uncertainDispatchesPreserved,
    cancelLossesRecorded,
    disconnects,
    reconnects,
    restartsSurvived,
  };
}

function buildReceipt({ scenario, journal, clock, horizonMs, assignments, stepsExecuted }) {
  const counters = invariantCounters(journal, assignments);
  const violations = [];
  if (clock.now > horizonMs) violations.push('clock_exceeded_horizon');
  if (assignments.length !== scenario.assignments.length) violations.push('assignment_projection_mismatch');

  const receipt = {
    schema: RECEIPT_SCHEMA,
    receiptVersion: RECEIPT_VERSION,
    scenarioId: scenario.scenarioId,
    scenarioDigest: canonicalDigest(scenario),
    fleetVersion: FLEET_VERSION,
    clock: { finalVirtualMs: clock.now, horizonMs },
    assignments: assignments.map((entry) => ({
      assignmentId: entry.spec.assignmentId,
      transport: entry.spec.transport,
      deadlineMs: entry.spec.deadlineMs,
      laneState: entry.transport.state,
      timedOut: entry.timedOut,
      timedOutAt: entry.timedOutAt,
      silentTimeout: entry.silentTimeout,
      wakeReasons: wakeReasonsFor(journal, entry.spec.assignmentId),
      providerSwitches: entry.providerSwitches,
      restartsSurvived: entry.restartsSurvived,
      ...entry.transport.projection(),
    })),
    journal: journal.projection(),
    invariants: {
      ...counters,
      contentFree: true,
    },
    violations,
  };
  // canonicalize both serializes deterministically and enforces the 64 KiB
  // receipt bound; exceeding it fails closed instead of truncating evidence.
  return JSON.parse(canonicalize(receipt).toString('utf8'));
}
