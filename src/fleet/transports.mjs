/**
 * Deterministic mock provider transports for R1 E03.
 *
 * Three transport families model the platform-facing provider contract as an
 * independent oracle, without importing or exercising any product code:
 *
 * - `persistent` — session-based providers (Grok / Cursor Local analogue).
 *   Supports exactly-one same-session attention reply, session continuity
 *   across reconnect/restart, and redelivery of provider events dropped
 *   during a disconnect.
 * - `one-shot` — single-activation providers (DSH analogue). One prompt per
 *   assignment, same-session replies are unsupported, and an uncertain
 *   dispatch is preserved as unresolved evidence and never replayed.
 * - `cloud` — remote-workspace providers (Cursor Cloud analogue). Requires a
 *   pushed base SHA, records request/agent-run/branch/head identity,
 *   de-duplicates delivery callbacks idempotently, and reconciles
 *   request/branch/SHA identity against provider-reported values.
 *
 * Shared invariants enforced here:
 * - Dispatch intent is journaled before any send. Once a send may have
 *   happened, a second dispatch is rejected (`replay_rejected`) and callers
 *   must refuse fallback while `hasPossibleDispatch()` is true.
 * - Cancellation preserves evidence when confirmation is lost.
 * - Late terminal events are recorded, never discarded, and never overwrite
 *   an already-settled verified outcome.
 * - All state is content-free and serializable; `snapshot()`/`restore()`
 *   recover the exact transport without re-dispatching.
 *
 * Transports are synchronous pure state machines: they consume operations in
 * order and stamp journal events. Virtual time lives in the scenario runner.
 */

import {
  FleetJournal,
  checkBranch,
  checkId,
  checkKeys,
  checkNonNegativeInt,
  checkSha40,
  deriveId,
} from './journal.mjs';
import { canonicalDigest } from './journal.mjs';

export const TRANSPORT_KINDS = Object.freeze(['persistent', 'one-shot', 'cloud']);
export const TERMINAL_OUTCOMES = Object.freeze(['success', 'failed']);
export const IDENTITY_FIELDS = Object.freeze(['branch', 'headSha', 'requestId']);
export const MAX_QUEUED_PROVIDER_EVENTS = 16;
const SNAPSHOT_VERSION = 1;

const DISPATCH_OP_KEYS = ['severAfterIntent'];
const PROGRESS_OP_KEYS = ['bytes'];
const ATTENTION_OP_KEYS = ['questionId'];
const REPLY_OP_KEYS = ['questionId', 'responseBytes'];
const TERMINAL_OP_KEYS = ['outcome'];
const CALLBACK_OP_KEYS = ['callbackId', 'headSha'];
const MUTATE_OP_KEYS = ['field'];
const CANCEL_OP_KEYS = ['loseConfirmation'];

function checkBoolean(value, label) {
  if (typeof value !== 'boolean') throw new Error(`${label}: must be boolean`);
  return value;
}

function reject(op, reason, extra = {}) {
  return { accepted: false, op, reason, ...extra };
}

/** Deterministic stand-in git SHA derived from canonical parts. */
function syntheticSha(parts) {
  return canonicalDigest(parts).slice(0, 40);
}

/**
 * Shared transport core: journal wiring, link state, dispatch ledger,
 * cancellation evidence, terminal ledger, late/duplicate handling, and
 * snapshot/restore.
 */
class TransportBase {
  // Concrete subclasses assign `kindName()` and run `init()`; the base class
  // is never instantiated directly.
  init({ assignmentId, journal }) {
    this.kind = this.kindName();
    this.assignmentId = checkId(assignmentId, 'assignmentId');
    if (!(journal instanceof FleetJournal)) throw new Error('transport: FleetJournal required');
    this.journal = journal;
    this.linkUp = true;
    this.dispatchAttempts = 0;
    this.dispatches = []; // {dispatchId, outcome: 'certain'}
    this.dispatchUncertain = false;
    this.possibleDispatch = false; // true once a send may have happened
    this.lastDispatchFailedPre = false;
    this.cancels = []; // {confirmed, phase}
    this.cancelUnconfirmed = false;
    this.terminals = []; // {outcome, late}
    this.settledOutcome = null;
    this.droppedEvents = 0;
    this.reconnects = 0;
    this.queue = []; // provider events held while disconnected
    this.seq = 0; // per-assignment counter feeding deterministic ids
    this.restoredFrom = null;
  }

  kindName() {
    throw new Error('transport: subclasses must implement kindName()');
  }

  get state() {
    return this.computeLaneState();
  }

  nextOpId(prefix) {
    this.seq += 1;
    return deriveId(prefix, [this.assignmentId, this.seq]);
  }

  /** True once a prompt may have been sent: replay and fallback are dead. */
  hasPossibleDispatch() {
    return this.possibleDispatch;
  }

  setLink(up) {
    checkBoolean(up, 'setLink');
    const wasUp = this.linkUp;
    this.linkUp = up;
    if (wasUp && !up) {
      this.journal.record('link_down', { assignmentId: this.assignmentId });
      this.onLinkDown();
    } else if (!wasUp && up) {
      this.journal.record('link_up', { assignmentId: this.assignmentId });
      this.onLinkUp();
    }
    return { linkUp: this.linkUp };
  }

  /** Deterministic disconnect control: resume from the durable cursor. */
  reconnect() {
    this.reconnects += 1;
    const link = this.setLink(true);
    return { reconnected: true, ...link };
  }

  onLinkDown() {}

  onLinkUp() {
    this.flushQueue();
  }

  /**
   * Run a provider-originated operation now when connected, otherwise queue
   * bounded redelivery. Results are uniform: `{accepted, op, ...}` plus
   * `delivered`/`queued` transport detail.
   */
  holdOrRun(op, run) {
    if (this.linkUp) {
      return { ...run(), op, delivered: true };
    }
    if (this.queue.length >= MAX_QUEUED_PROVIDER_EVENTS) {
      throw new Error(`transport: provider event queue bound ${MAX_QUEUED_PROVIDER_EVENTS} reached`);
    }
    this.queue.push(run);
    this.droppedEvents += 1;
    this.journal.record('event_dropped', { assignmentId: this.assignmentId });
    return { accepted: true, op, delivered: false, queued: true };
  }

  flushQueue() {
    while (this.queue.length > 0) {
      const run = this.queue.shift();
      this.journal.record('redeliver', { assignmentId: this.assignmentId });
      run();
    }
  }

  dispatch({ severAfterIntent = false } = {}) {
    checkKeys({ severAfterIntent }, DISPATCH_OP_KEYS, 'dispatch');
    checkBoolean(severAfterIntent, 'dispatch.severAfterIntent');
    this.dispatchAttempts += 1;
    if (this.settledOutcome || this.cancels.length > 0) {
      return this.rejectDispatch('already_settled');
    }
    if (this.possibleDispatch) {
      // A prompt may already exist at the provider: never resend.
      return this.rejectDispatch('replay_rejected');
    }
    if (!this.linkUp) {
      // Definitely nothing was sent: pre-dispatch failure, retry allowed.
      this.lastDispatchFailedPre = true;
      this.journal.record('dispatch_rejected', { assignmentId: this.assignmentId, reason: 'link_down' });
      return reject('dispatch', 'link_down');
    }
    const preflight = this.preflightDispatch();
    if (preflight !== null) {
      this.lastDispatchFailedPre = true;
      this.journal.record('dispatch_rejected', { assignmentId: this.assignmentId, reason: preflight });
      return reject('dispatch', preflight);
    }
    // Dispatch intent is durable before the send may happen.
    const dispatchId = this.nextOpId('dsp');
    this.journal.record('dispatch_intent', { assignmentId: this.assignmentId, dispatchId });
    if (severAfterIntent) {
      // The channel dropped after intent persisted but before the provider
      // acknowledged: whether the prompt arrived is unknowable.
      this.dispatchUncertain = true;
      this.possibleDispatch = true;
      this.journal.record('dispatch_uncertain', { assignmentId: this.assignmentId, dispatchId });
      return { accepted: true, op: 'dispatch', certain: false, dispatchId };
    }
    this.possibleDispatch = true;
    this.lastDispatchFailedPre = false;
    this.dispatches.push({ dispatchId, outcome: 'certain' });
    this.journal.record('dispatch_ack', { assignmentId: this.assignmentId, dispatchId });
    this.onDispatched(dispatchId);
    return { accepted: true, op: 'dispatch', certain: true, dispatchId };
  }

  rejectDispatch(reason) {
    this.journal.record('dispatch_rejected', { assignmentId: this.assignmentId, reason });
    return reject('dispatch', reason);
  }

  /** Return a rejection reason string, or null when preflight passes. */
  preflightDispatch() {
    return null;
  }

  onDispatched() {}

  deliverProgress({ bytes } = {}) {
    checkKeys({ bytes }, PROGRESS_OP_KEYS, 'progress');
    if (bytes !== undefined) checkNonNegativeInt(bytes, 'progress.bytes');
    return this.holdOrRun('progress', () => {
      this.journal.record('progress', {
        assignmentId: this.assignmentId, bytes: bytes ?? 0, wake: 'none',
      });
      return { accepted: true, bytes: bytes ?? 0 };
    });
  }

  deliverTerminal({ outcome } = {}) {
    checkKeys({ outcome }, TERMINAL_OP_KEYS, 'terminal');
    if (!TERMINAL_OUTCOMES.includes(outcome)) {
      throw new Error(`terminal: outcome must be one of ${TERMINAL_OUTCOMES.join('|')}`);
    }
    return this.holdOrRun('terminal', () => this.applyTerminal(outcome));
  }

  applyTerminal(outcome) {
    if (this.settledOutcome) {
      // Late terminal: kept as evidence; never replaces the verified result.
      this.terminals.push({ outcome, late: true });
      this.journal.record('terminal_late', {
        assignmentId: this.assignmentId, outcome, wake: 'child_terminal',
      });
      return { accepted: true, op: 'terminal', late: true };
    }
    this.settledOutcome = outcome;
    this.terminals.push({ outcome, late: false });
    this.onSettled();
    this.journal.record('terminal', {
      assignmentId: this.assignmentId, outcome, wake: 'child_terminal',
    });
    return { accepted: true, op: 'terminal', late: false };
  }

  requestCancel({ loseConfirmation = false } = {}) {
    checkKeys({ loseConfirmation }, CANCEL_OP_KEYS, 'cancel');
    checkBoolean(loseConfirmation, 'cancel.loseConfirmation');
    this.journal.record('cancel_requested', {
      assignmentId: this.assignmentId, wake: 'cancellation',
    });
    if (!this.possibleDispatch) {
      this.cancels.push({ confirmed: true, phase: 'pre_dispatch' });
      this.journal.record('cancel_confirmed', {
        assignmentId: this.assignmentId, phase: 'pre_dispatch',
      });
      return { accepted: true, op: 'cancel', confirmed: true, phase: 'pre_dispatch' };
    }
    const confirmable = this.linkUp && !this.dispatchUncertain && !loseConfirmation;
    if (confirmable) {
      this.cancels.push({ confirmed: true, phase: 'post_dispatch' });
      this.journal.record('cancel_confirmed', {
        assignmentId: this.assignmentId, phase: 'post_dispatch',
      });
      this.onCancelledConfirmed();
      return { accepted: true, op: 'cancel', confirmed: true, phase: 'post_dispatch' };
    }
    // Confirmation lost or impossible: keep uncertain-cancellation evidence
    // instead of pretending the lane ended.
    this.cancelUnconfirmed = true;
    this.cancels.push({ confirmed: false, phase: 'post_dispatch' });
    this.journal.record('cancel_unconfirmed', {
      assignmentId: this.assignmentId,
      cause: this.dispatchUncertain ? 'dispatch_uncertain' : 'confirmation_lost',
    });
    return { accepted: true, op: 'cancel', confirmed: false, phase: 'post_dispatch' };
  }

  onCancelledConfirmed() {}

  onSettled() {}

  snapshot() {
    this.journal.record('snapshot', { assignmentId: this.assignmentId });
    return {
      v: SNAPSHOT_VERSION,
      kind: this.kind,
      assignmentId: this.assignmentId,
      state: {
        linkUp: this.linkUp,
        dispatchAttempts: this.dispatchAttempts,
        dispatches: this.dispatches,
        dispatchUncertain: this.dispatchUncertain,
        possibleDispatch: this.possibleDispatch,
        lastDispatchFailedPre: this.lastDispatchFailedPre,
        cancels: this.cancels,
        cancelUnconfirmed: this.cancelUnconfirmed,
        terminals: this.terminals,
        settledOutcome: this.settledOutcome,
        droppedEvents: this.droppedEvents,
        reconnects: this.reconnects,
        seq: this.seq,
        specific: this.snapshotSpecific(),
      },
    };
  }

  restore(snapshot) {
    if (!snapshot || snapshot.v !== SNAPSHOT_VERSION) {
      throw new Error('restore: snapshot version mismatch');
    }
    if (snapshot.kind !== this.kind || snapshot.assignmentId !== this.assignmentId) {
      throw new Error('restore: snapshot identity mismatch');
    }
    const s = snapshot.state;
    this.linkUp = s.linkUp;
    this.dispatchAttempts = s.dispatchAttempts;
    this.dispatches = s.dispatches;
    this.dispatchUncertain = s.dispatchUncertain;
    this.possibleDispatch = s.possibleDispatch;
    this.lastDispatchFailedPre = s.lastDispatchFailedPre;
    this.cancels = s.cancels;
    this.cancelUnconfirmed = s.cancelUnconfirmed;
    this.terminals = s.terminals;
    this.settledOutcome = s.settledOutcome;
    this.droppedEvents = s.droppedEvents;
    this.reconnects = s.reconnects;
    this.seq = s.seq;
    this.restoreSpecific(s.specific);
    this.restoredFrom = deriveId('snap', [this.assignmentId, this.dispatchAttempts, this.terminals.length]);
    this.journal.record('restored', { assignmentId: this.assignmentId });
    return { restored: true };
  }

  snapshotSpecific() {
    return {};
  }

  restoreSpecific() {}

  /**
   * Derived lane state. Precedence (documented oracle order):
   * 1 cancelled_pre_dispatch, 2 settled_*, 3 dispatch_uncertain,
   * 4 unresolved_attention, 5 reconcile_failed, 6 cancel_unconfirmed,
   * 7 cancelled_confirmed, 8 pre_dispatch_failed, 9 running/idle.
   */
  computeLaneState() {
    if (this.cancels.length > 0 && !this.possibleDispatch) return 'cancelled_pre_dispatch';
    if (this.settledOutcome) return `settled_${this.settledOutcome}`;
    if (this.dispatchUncertain) return 'dispatch_uncertain';
    const lane = this.computeLaneSpecific();
    if (lane !== null) return lane;
    if (this.cancelUnconfirmed) return 'cancel_unconfirmed';
    if (this.cancels.length > 0) return 'cancelled_confirmed';
    if (this.lastDispatchFailedPre) return 'pre_dispatch_failed';
    return this.dispatchAttempts > 0 ? 'running' : 'idle';
  }

  /** Lane-specific override; returns null to defer to shared rules. */
  computeLaneSpecific() {
    return null;
  }

  /** Content-free receipt projection for this assignment. */
  projection() {
    return {
      assignmentId: this.assignmentId,
      transport: this.kind,
      laneState: this.state,
      linkUp: this.linkUp,
      dispatchAttempts: this.dispatchAttempts,
      dispatches: this.dispatches,
      cancels: this.cancels,
      terminals: this.terminals,
      droppedEvents: this.droppedEvents,
      reconnects: this.reconnects,
      restoredFrom: this.restoredFrom,
      specific: this.projectionSpecific(),
    };
  }

  projectionSpecific() {
    return {};
  }
}

/**
 * Session-based provider. Same-session attention replies are exactly-once;
 * one execution-time reply round per lane; sessions survive reconnects.
 */
export class PersistentTransport extends TransportBase {
  kindName() {
    return 'persistent';
  }

  init(options) {
    super.init(options);
    this.sessionId = null;
    this.sessionOpen = false;
    this.questions = new Map(); // questionId -> {questionId,status,replies}
    this.replyRoundUsed = false;
    this.unresolvedAttention = false;
  }

  onDispatched(dispatchId) {
    this.sessionId = deriveId('ses', [this.assignmentId, dispatchId]);
    this.sessionOpen = true;
    this.journal.record('session_opened', {
      assignmentId: this.assignmentId, sessionId: this.sessionId,
    });
  }

  raiseAttention({ questionId } = {}) {
    checkKeys({ questionId }, ATTENTION_OP_KEYS, 'attention');
    checkId(questionId, 'questionId');
    return this.holdOrRun('attention', () => {
      if (!this.sessionOpen) {
        // No active session: a provider question cannot exist yet.
        this.journal.record('event_dropped', { assignmentId: this.assignmentId });
        return { accepted: false, questionId, reason: 'session_not_open' };
      }
      if (this.questions.has(questionId)) {
        this.journal.record('attention', {
          assignmentId: this.assignmentId, sessionId: this.sessionId,
          questionId, duplicate: true, wake: 'attention',
        });
        return { accepted: true, questionId, duplicate: true };
      }
      // At most one execution-time reply round: a second new question after
      // that round becomes unresolved evidence, never a fresh continuation.
      const replySupported = !this.replyRoundUsed;
      this.questions.set(questionId, {
        questionId,
        status: replySupported ? 'open' : 'unresolved',
        replies: 0,
      });
      if (!replySupported) this.unresolvedAttention = true;
      this.journal.record('attention', {
        assignmentId: this.assignmentId, sessionId: this.sessionId,
        questionId, replySupported, wake: 'attention',
      });
      return { accepted: true, questionId, replySupported };
    });
  }

  sendReply({ questionId, responseBytes } = {}) {
    checkKeys({ questionId, responseBytes }, REPLY_OP_KEYS, 'reply');
    checkId(questionId, 'questionId');
    if (responseBytes !== undefined) checkNonNegativeInt(responseBytes, 'reply.responseBytes');
    if (!this.sessionOpen || !this.linkUp) {
      this.journal.record('reply_rejected', {
        assignmentId: this.assignmentId, questionId, reason: 'session_not_connected',
      });
      return reject('reply', 'session_not_connected');
    }
    const question = this.questions.get(questionId);
    if (!question) {
      this.journal.record('reply_rejected', {
        assignmentId: this.assignmentId, questionId, reason: 'unknown_question',
      });
      return reject('reply', 'unknown_question');
    }
    if (question.status === 'unresolved') {
      this.journal.record('reply_rejected', {
        assignmentId: this.assignmentId, questionId, reason: 'reply_round_exhausted',
      });
      return reject('reply', 'reply_round_exhausted');
    }
    if (question.replies > 0) {
      this.journal.record('reply_rejected', {
        assignmentId: this.assignmentId, questionId, reason: 'duplicate_reply',
      });
      return reject('reply', 'duplicate_reply');
    }
    question.replies = 1;
    question.status = 'answered';
    this.replyRoundUsed = true;
    this.journal.record('reply', {
      assignmentId: this.assignmentId, sessionId: this.sessionId,
      questionId, responseBytes: responseBytes ?? 0,
    });
    return { accepted: true, op: 'reply', questionId };
  }

  onLinkDown() {
    this.sessionOpen = false;
  }

  onLinkUp() {
    // Session continuity: the same session resumes from the durable cursor.
    if (this.sessionId && this.settledOutcome === null && !this.dispatchUncertain) {
      this.sessionOpen = true;
    }
    this.flushQueue();
  }

  onCancelledConfirmed() {
    this.sessionOpen = false;
  }

  onSettled() {
    this.sessionOpen = false;
  }

  computeLaneSpecific() {
    if (this.unresolvedAttention) return 'unresolved_attention';
    if (this.sessionOpen) return 'session_open';
    return null;
  }

  snapshotSpecific() {
    return {
      sessionId: this.sessionId,
      sessionOpen: this.sessionOpen,
      questions: [...this.questions.values()],
      replyRoundUsed: this.replyRoundUsed,
      unresolvedAttention: this.unresolvedAttention,
    };
  }

  restoreSpecific(specific) {
    if (
      !Array.isArray(specific.questions)
      || (specific.sessionId !== null && typeof specific.sessionId !== 'string')
      || typeof specific.sessionOpen !== 'boolean'
      || typeof specific.replyRoundUsed !== 'boolean'
      || typeof specific.unresolvedAttention !== 'boolean'
    ) {
      throw new Error('restore: malformed persistent snapshot state');
    }
    for (const q of specific.questions) {
      if (!q || typeof q.questionId !== 'string' || !Number.isInteger(q.replies)
        || !['open', 'answered', 'unresolved'].includes(q.status)) {
        throw new Error('restore: malformed persistent question state');
      }
    }
    this.sessionId = specific.sessionId;
    this.sessionOpen = specific.sessionOpen;
    this.questions = new Map(specific.questions.map((q) => [q.questionId, q]));
    this.replyRoundUsed = specific.replyRoundUsed;
    this.unresolvedAttention = specific.unresolvedAttention;
  }

  projectionSpecific() {
    return {
      sessionId: this.sessionId,
      sessionOpen: this.sessionOpen,
      questions: [...this.questions.values()],
      replyRoundUsed: this.replyRoundUsed,
      unresolvedAttention: this.unresolvedAttention,
    };
  }
}

/** Single-activation provider: one prompt, no continuation, no replay. */
export class OneShotTransport extends TransportBase {
  kindName() {
    return 'one-shot';
  }

  init(options) {
    super.init(options);
    this.questions = [];
    this.unresolvedAttention = false;
  }

  raiseAttention({ questionId } = {}) {
    checkKeys({ questionId }, ATTENTION_OP_KEYS, 'attention');
    checkId(questionId, 'questionId');
    return this.holdOrRun('attention', () => {
      // One-shot providers cannot receive a same-session reply; the question
      // becomes unresolved evidence instead of a fabricated continuation.
      this.unresolvedAttention = true;
      this.questions.push({ questionId, status: 'unresolved', replies: 0 });
      this.journal.record('attention', {
        assignmentId: this.assignmentId, questionId,
        replySupported: false, wake: 'attention',
      });
      return { accepted: true, questionId, replySupported: false };
    });
  }

  sendReply({ questionId, responseBytes } = {}) {
    checkKeys({ questionId, responseBytes }, REPLY_OP_KEYS, 'reply');
    checkId(questionId, 'questionId');
    if (responseBytes !== undefined) checkNonNegativeInt(responseBytes, 'reply.responseBytes');
    this.journal.record('reply_rejected', {
      assignmentId: this.assignmentId, questionId, reason: 'reply_unsupported',
    });
    return reject('reply', 'reply_unsupported');
  }

  computeLaneSpecific() {
    if (this.unresolvedAttention) return 'unresolved_attention';
    return null;
  }

  snapshotSpecific() {
    return { questions: this.questions, unresolvedAttention: this.unresolvedAttention };
  }

  restoreSpecific(specific) {
    if (!Array.isArray(specific.questions) || typeof specific.unresolvedAttention !== 'boolean') {
      throw new Error('restore: malformed one-shot snapshot state');
    }
    this.questions = specific.questions;
    this.unresolvedAttention = specific.unresolvedAttention;
  }

  projectionSpecific() {
    return { questions: this.questions, unresolvedAttention: this.unresolvedAttention };
  }
}

/**
 * Remote-workspace provider. Requires an exact pushed base SHA, keeps
 * request/agent-run/branch/head identity, de-duplicates callbacks, and
 * reconciles reported identity against expectations.
 */
export class CloudTransport extends TransportBase {
  kindName() {
    return 'cloud';
  }

  init(options) {
    const spec = options.spec && typeof options.spec === 'object' ? options.spec.cloud : undefined;
    if (!spec) throw new Error('cloud: spec.cloud required');
    checkKeys(spec, ['branch', 'baseSha', 'pushed'], 'spec.cloud');
    this.expectedBranch = checkBranch(spec.branch, 'spec.cloud.branch');
    this.baseSha = checkSha40(spec.baseSha, 'spec.cloud.baseSha');
    this.pushed = spec.pushed === true;
    super.init(options);
    this.requestId = null;
    this.agentRunId = null;
    this.reported = { requestId: null, agentRunId: null, branch: this.expectedBranch, headSha: null };
    this.headLedger = []; // accepted head SHAs, in delivery order
    this.callbacks = { accepted: 0, suppressed: 0, seen: [] };
    this.discrepancies = [];
    this.reconcileRuns = 0;
  }

  preflightDispatch() {
    // Cloud must begin from an exact SHA already visible to the provider.
    return this.pushed ? null : 'base_sha_not_visible';
  }

  onDispatched(dispatchId) {
    this.requestId = deriveId('req', [this.assignmentId, dispatchId]);
    this.agentRunId = deriveId('run', [this.requestId]);
    this.reported = {
      requestId: this.requestId,
      agentRunId: this.agentRunId,
      branch: this.expectedBranch,
      headSha: this.baseSha,
    };
  }

  get expectedHeadSha() {
    return this.headLedger.length > 0
      ? this.headLedger[this.headLedger.length - 1]
      : this.baseSha;
  }

  deliverCallback({ callbackId, headSha } = {}) {
    checkKeys({ callbackId, headSha }, CALLBACK_OP_KEYS, 'callback');
    checkId(callbackId, 'callbackId', 100);
    if (headSha !== undefined) checkSha40(headSha, 'callback.headSha');
    return this.holdOrRun('callback', () => {
      if (this.callbacks.seen.includes(callbackId)) {
        // Duplicate delivery callback: suppressed idempotently, counted,
        // and never applied twice.
        this.callbacks.suppressed += 1;
        this.journal.record('callback_duplicate', {
          assignmentId: this.assignmentId, callbackId,
        });
        return { accepted: false, callbackId, reason: 'duplicate' };
      }
      this.callbacks.seen.push(callbackId);
      this.callbacks.accepted += 1;
      if (headSha !== undefined) {
        // The callback is the provider's authoritative head report.
        this.reported.headSha = headSha;
        this.headLedger.push(headSha);
      }
      this.journal.record('callback', { assignmentId: this.assignmentId, callbackId });
      return { accepted: true, callbackId };
    });
  }

  mutateIdentity({ field } = {}) {
    checkKeys({ field }, MUTATE_OP_KEYS, 'mutate');
    if (!IDENTITY_FIELDS.includes(field)) {
      throw new Error(`mutate: field must be one of ${IDENTITY_FIELDS.join('|')}`);
    }
    return this.holdOrRun('mutate', () => {
      if (field === 'branch') {
        this.reported.branch = `${this.expectedBranch}-drift`;
      } else if (field === 'headSha') {
        this.reported.headSha = syntheticSha([this.assignmentId, 'head-drift']);
      } else if (field === 'requestId') {
        this.reported.requestId = this.requestId === null
          ? deriveId('req', ['unknown'])
          : deriveId('req', [this.requestId, 'drift']);
      }
      this.journal.record('identity_mutated', { assignmentId: this.assignmentId, field });
      return { accepted: true, field };
    });
  }

  reconcile() {
    this.reconcileRuns += 1;
    if (!this.possibleDispatch) {
      this.journal.record('reconcile', { assignmentId: this.assignmentId, ok: true, checked: 0 });
      return { ok: true, discrepancies: [] };
    }
    const found = [];
    if (this.reported.requestId !== this.requestId) found.push('request_mismatch');
    if (this.reported.agentRunId !== this.agentRunId) found.push('agent_run_mismatch');
    if (this.reported.branch !== this.expectedBranch) found.push('branch_mismatch');
    // A pending head is not a discrepancy; a reported head outside the
    // accepted ledger is.
    if (
      this.reported.headSha !== null
      && this.reported.headSha !== this.expectedHeadSha
    ) found.push('head_sha_mismatch');
    if (found.length > 0) {
      this.discrepancies = found;
      this.journal.record('reconcile', {
        assignmentId: this.assignmentId, ok: false,
        discrepancies: found.join(','), wake: 'reconcile',
      });
      return { ok: false, discrepancies: found };
    }
    this.journal.record('reconcile', {
      assignmentId: this.assignmentId, ok: true,
      checked: 4,
    });
    return { ok: true, discrepancies: [] };
  }

  computeLaneSpecific() {
    if (this.discrepancies.length > 0) return 'reconcile_failed';
    return null;
  }

  snapshotSpecific() {
    return {
      requestId: this.requestId,
      agentRunId: this.agentRunId,
      reported: this.reported,
      headLedger: this.headLedger,
      callbacks: this.callbacks,
      discrepancies: this.discrepancies,
      reconcileRuns: this.reconcileRuns,
      expectedBranch: this.expectedBranch,
      baseSha: this.baseSha,
      pushed: this.pushed,
    };
  }

  restoreSpecific(specific) {
    // Forged or cross-kind snapshots fail closed on identity validation.
    checkBranch(specific.expectedBranch, 'restore: expectedBranch');
    checkSha40(specific.baseSha, 'restore: baseSha');
    if (
      !Array.isArray(specific.headLedger)
      || !Array.isArray(specific.discrepancies)
      || !Array.isArray(specific.callbacks?.seen)
      || !Number.isInteger(specific.callbacks?.accepted)
      || !Number.isInteger(specific.callbacks?.suppressed)
      || !Number.isInteger(specific.reconcileRuns)
      || typeof specific.pushed !== 'boolean'
      || typeof specific.reported !== 'object'
    ) {
      throw new Error('restore: malformed cloud snapshot state');
    }
    for (const head of specific.headLedger) checkSha40(head, 'restore: headLedger');
    this.requestId = specific.requestId;
    this.agentRunId = specific.agentRunId;
    this.reported = specific.reported;
    this.headLedger = specific.headLedger;
    this.callbacks = specific.callbacks;
    this.discrepancies = specific.discrepancies;
    this.reconcileRuns = specific.reconcileRuns;
    this.expectedBranch = specific.expectedBranch;
    this.baseSha = specific.baseSha;
    this.pushed = specific.pushed;
  }

  projectionSpecific() {
    return {
      requestId: this.requestId,
      agentRunId: this.agentRunId,
      expectedBranch: this.expectedBranch,
      baseSha: this.baseSha,
      reported: this.reported,
      callbacks: { accepted: this.callbacks.accepted, suppressed: this.callbacks.suppressed },
      discrepancies: this.discrepancies,
      reconcileRuns: this.reconcileRuns,
    };
  }
}

const TRANSPORT_CLASSES = {
  persistent: PersistentTransport,
  'one-shot': OneShotTransport,
  cloud: CloudTransport,
};

/** Create one transport instance for an assignment. */
export function createTransport({ kind, assignmentId, journal, spec = {} }) {
  const Cls = TRANSPORT_CLASSES[kind];
  if (!Cls) throw new Error(`transport: unknown kind ${kind}`);
  const transport = new Cls();
  transport.init({ assignmentId, journal, spec });
  return transport;
}

/** Rebuild a transport from a snapshot without re-dispatching. */
export function restoreTransport(snapshot, { journal }) {
  const Cls = TRANSPORT_CLASSES[snapshot.kind];
  if (!Cls) throw new Error(`restore: unknown transport kind ${snapshot.kind}`);
  const specific = (snapshot.state && snapshot.state.specific) || {};
  const spec = snapshot.kind === 'cloud'
    ? {
        cloud: {
          branch: typeof specific.expectedBranch === 'string' ? specific.expectedBranch : 'restored',
          baseSha: typeof specific.baseSha === 'string' ? specific.baseSha : '0'.repeat(40),
          pushed: specific.pushed !== false,
        },
      }
    : {};
  const transport = new Cls();
  transport.init({ assignmentId: snapshot.assignmentId, journal, spec });
  transport.restore(snapshot);
  return transport;
}
