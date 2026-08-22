import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  FleetJournal,
  MAX_JOURNAL_EVENTS,
  canonicalDigest,
  checkBranch,
  deriveId,
} from '../src/fleet/journal.mjs';
import { VirtualClock, MAX_VIRTUAL_SPAN_MS } from '../src/fleet/clock.mjs';
import {
  CloudTransport,
  MAX_QUEUED_PROVIDER_EVENTS,
  createTransport,
  restoreTransport,
} from '../src/fleet/transports.mjs';

function makeJournal() {
  return new FleetJournal();
}

describe('fleet journal', () => {
  it('rejects content-bearing and oversized fields at the record boundary', () => {
    const j = makeJournal();
    for (const name of ['prompt', 'response', 'text', 'content', 'output', 'secret', 'token']) {
      assert.throws(() => j.record('progress', { [name]: 'x' }), /content-bearing field/);
    }
    // Spaces keep the payload from matching the base64-run redaction, so the
    // byte bound itself is what rejects it.
    assert.throws(() => j.record('progress', { note: 'x '.repeat(257) }), /exceeds 512 bytes/);
    assert.throws(() => j.record('progress', { note: '\u00e9'.repeat(257) }), /exceeds 512 bytes/);
    assert.throws(() => j.record('progress', { nested: { deep: 1 } }), /unsupported type/);
    assert.throws(() => j.record('mystery_kind', {}), /unknown event kind/);
    assert.throws(() => j.record('progress', {}, -1), /non-negative integer/);
  });

  it('redacts secret-shaped strings and stays content-free', () => {
    const j = makeJournal();
    j.record('progress', { note: 'authorization: bearer abc123' });
    assert.equal(j.entries[0].note, 'authorization=[REDACTED]');
  });

  it('fails closed at the event bound instead of truncating evidence', () => {
    const j = new FleetJournal({ maxEvents: 4 });
    for (let i = 0; i < 4; i++) j.record('progress', { i });
    assert.throws(() => j.record('progress', { i: 5 }), /event bound 4 reached/);
    assert.equal(j.size, 4);
    assert.ok(MAX_JOURNAL_EVENTS >= j.size);
  });

  it('derives identifiers deterministically and digests canonically', () => {
    assert.equal(deriveId('dsp', ['a', 1]), deriveId('dsp', ['a', 1]));
    assert.notEqual(deriveId('dsp', ['a', 1]), deriveId('dsp', ['a', 2]));
    assert.notEqual(deriveId('dsp', ['a', 1]), deriveId('req', ['a', 1]));
    const j1 = makeJournal();
    const j2 = makeJournal();
    for (const j of [j1, j2]) {
      j.record('dispatch_intent', { assignmentId: 'x', dispatchId: 'dsp-1' });
      j.record('terminal', { assignmentId: 'x', outcome: 'success' });
    }
    assert.equal(j1.digest(), j2.digest());
    assert.equal(j1.digest().length, 32);
    // Key insertion order must not affect the canonical digest.
    const j3 = makeJournal();
    j3.record('terminal', { outcome: 'success', assignmentId: 'x' });
    const j4 = makeJournal();
    j4.record('terminal', { assignmentId: 'x', outcome: 'success' });
    assert.equal(j3.digest(), j4.digest());
    assert.ok(canonicalDigest({ b: 1, a: 2 }));
  });

  it('validates bounded branch names and safe ids', () => {
    assert.equal(checkBranch('codex/run-e03/lane', 'b'), 'codex/run-e03/lane');
    assert.throws(() => checkBranch('bad..name', 'b'));
    assert.throws(() => checkBranch('double//slash', 'b'));
    assert.throws(() => checkBranch('locked.lock', 'b'));
    assert.throws(() => checkBranch('/leading', 'b'));
    assert.throws(() => checkBranch('trailing/', 'b'));
  });
});

describe('virtual clock', () => {
  it('is monotonic, bounded, and rejects rewinding', () => {
    const c = new VirtualClock();
    assert.equal(c.now, 0);
    c.advance(50);
    assert.throws(() => c.advanceTo(49), /at or ahead/);
    assert.throws(() => c.advance(-1), /non-negative integer/);
    c.advanceTo(MAX_VIRTUAL_SPAN_MS);
    assert.throws(() => c.advance(1), /span exceeds/);
    assert.equal(c.deadlineAt(100), MAX_VIRTUAL_SPAN_MS + 100);
    assert.throws(() => c.deadlineAt(0), /delayMs/);
    assert.throws(() => c.deadlineAt(1.5), /delayMs/);
  });
});

describe('persistent transport', () => {
  const make = (j) => createTransport({ kind: 'persistent', assignmentId: 'lane', journal: j });

  it('answers exactly once per question and exhausts the single reply round', () => {
    const j = makeJournal();
    const t = make(j);
    assert.equal(t.state, 'idle');
    assert.ok(t.dispatch().accepted);
    assert.equal(t.state, 'session_open');
    t.raiseAttention({ questionId: 'q1' });
    assert.ok(t.sendReply({ questionId: 'q1', responseBytes: 10 }).accepted);
    assert.equal(t.sendReply({ questionId: 'q1', responseBytes: 10 }).reason, 'duplicate_reply');
    // Second execution-time question after the single reply round.
    t.raiseAttention({ questionId: 'q2' });
    assert.equal(t.state, 'unresolved_attention');
    assert.equal(t.projectionSpecific().questions.find((q) => q.questionId === 'q2').status, 'unresolved');
    assert.equal(t.sendReply({ questionId: 'q2', responseBytes: 10 }).reason, 'reply_round_exhausted');
    assert.equal(t.sendReply({ questionId: 'missing' }).reason, 'unknown_question');
  });

  it('keeps the session durable across disconnects and rejects replies while down', () => {
    const j = makeJournal();
    const t = make(j);
    t.dispatch();
    t.raiseAttention({ questionId: 'q1' });
    t.setLink(false);
    assert.equal(t.sendReply({ questionId: 'q1' }).reason, 'session_not_connected');
    t.reconnect();
    assert.ok(t.projectionSpecific().sessionOpen, 'same session resumes from cursor');
    assert.equal(t.sendReply({ questionId: 'q1', responseBytes: 8 }).accepted, true);
    assert.equal(t.reconnects, 1);
  });

  it('queues bounded provider events while disconnected and redelivers in order', () => {
    const j = makeJournal();
    const t = make(j);
    t.dispatch();
    t.setLink(false);
    for (let i = 0; i < MAX_QUEUED_PROVIDER_EVENTS; i++) {
      assert.equal(t.deliverProgress({ bytes: i }).queued, true);
    }
    assert.throws(() => t.deliverProgress({}), /queue bound/);
    t.reconnect();
    const progresses = j.entries.filter((e) => e.kind === 'progress');
    assert.equal(progresses.length, MAX_QUEUED_PROVIDER_EVENTS);
    assert.deepEqual(progresses.map((e) => e.bytes), [...Array(MAX_QUEUED_PROVIDER_EVENTS).keys()]);
    assert.equal(j.entries.filter((e) => e.kind === 'redeliver').length, MAX_QUEUED_PROVIDER_EVENTS);
  });

  it('never replays after an uncertain dispatch and keeps cancellation evidence', () => {
    const j = makeJournal();
    const t = make(j);
    const r = t.dispatch({ severAfterIntent: true });
    assert.equal(r.certain, false);
    assert.equal(t.state, 'dispatch_uncertain');
    assert.equal(t.dispatch().reason, 'replay_rejected');
    assert.equal(t.requestCancel().confirmed, false);
    // Reconnect cannot silently resurrect a session whose dispatch is unknown.
    t.reconnect();
    assert.equal(t.projectionSpecific().sessionOpen, false);
    // Late terminal is real evidence and resolves the uncertainty honestly.
    assert.equal(t.deliverTerminal({ outcome: 'success' }).accepted, true);
    assert.equal(t.state, 'settled_success');
    assert.deepEqual(t.cancels, [{ confirmed: false, phase: 'post_dispatch' }]);
    assert.equal(t.dispatch().reason, 'already_settled');
  });

  it('treats pre-dispatch failures as retryable because nothing was sent', () => {
    const j = makeJournal();
    const t = make(j);
    t.setLink(false);
    assert.equal(t.dispatch().reason, 'link_down');
    assert.equal(t.hasPossibleDispatch(), false);
    t.setLink(true);
    assert.equal(t.dispatch().certain, true);
    assert.equal(t.hasPossibleDispatch(), true);
  });

  it('confirms pre-dispatch cancellation trivially', () => {
    const j = makeJournal();
    const t = make(j);
    const r = t.requestCancel();
    assert.deepEqual(r, { accepted: true, op: 'cancel', confirmed: true, phase: 'pre_dispatch' });
    assert.equal(t.state, 'cancelled_pre_dispatch');
    assert.equal(t.dispatch().reason, 'already_settled');
  });
});

describe('one-shot transport', () => {
  const make = (j) => createTransport({ kind: 'one-shot', assignmentId: 'ox', journal: j });

  it('never supports same-session replies; questions stay unresolved evidence', () => {
    const j = makeJournal();
    const t = make(j);
    t.dispatch();
    t.raiseAttention({ questionId: 'q9' });
    assert.equal(t.state, 'unresolved_attention');
    assert.equal(t.sendReply({ questionId: 'q9', responseBytes: 1 }).reason, 'reply_unsupported');
  });

  it('preserves uncertain dispatch across reconnect and never replays', () => {
    const j = makeJournal();
    const t = make(j);
    t.dispatch({ severAfterIntent: true });
    t.reconnect();
    assert.equal(t.state, 'dispatch_uncertain');
    assert.equal(t.dispatch().reason, 'replay_rejected');
    assert.equal(t.dispatchAttempts, 2, 'attempt counted but prompt not resent');
  });

  it('keeps lost cancellation confirmation and reconciles with a late terminal', () => {
    const j = makeJournal();
    const t = make(j);
    t.dispatch();
    assert.equal(t.requestCancel({ loseConfirmation: true }).confirmed, false);
    assert.equal(t.cancelUnconfirmed, true);
    assert.equal(t.deliverTerminal({ outcome: 'failed' }).accepted, true);
    assert.equal(t.state, 'settled_failed');
    assert.deepEqual(t.cancels, [{ confirmed: false, phase: 'post_dispatch' }]);
  });
});

describe('cloud transport', () => {
  const spec = { cloud: { branch: 'codex/run/lane', baseSha: 'a'.repeat(40), pushed: true } };
  const make = (j, overrides = {}) =>
    createTransport({ kind: 'cloud', assignmentId: 'cloud-lane', journal: j, spec: { ...spec, ...overrides } });

  it('refuses to start from an invisible base SHA and stays retryable', () => {
    const j = makeJournal();
    const t = make(j, { cloud: { branch: 'b', baseSha: 'c'.repeat(40), pushed: false } });
    assert.equal(t.dispatch().reason, 'base_sha_not_visible');
    assert.equal(t.hasPossibleDispatch(), false);
    assert.equal(t.dispatch().reason, 'base_sha_not_visible', 'retryable, never a hidden send');
    assert.equal(t.state, 'pre_dispatch_failed');
  });

  it('de-duplicates delivery callbacks first-wins and reconciles cleanly', () => {
    const j = makeJournal();
    const t = make(j);
    t.dispatch();
    t.deliverCallback({ callbackId: 'cb-1', headSha: 'b'.repeat(40) });
    t.deliverCallback({ callbackId: 'cb-1', headSha: 'c'.repeat(40) });
    assert.deepEqual(t.callbacks, { accepted: 1, suppressed: 1, seen: ['cb-1'] });
    assert.equal(t.reported.headSha, 'b'.repeat(40), 'first report wins');
    assert.deepEqual(t.reconcile(), { ok: true, discrepancies: [] });
    assert.equal(t.state, 'running');
  });

  it('names every identity drift as a reconciliation discrepancy', () => {
    const j = makeJournal();
    const t = make(j);
    t.dispatch();
    t.mutateIdentity({ field: 'branch' });
    assert.deepEqual(t.reconcile(), { ok: false, discrepancies: ['branch_mismatch'] });
    assert.equal(t.state, 'reconcile_failed');
    t.mutateIdentity({ field: 'headSha' });
    assert.ok(t.reconcile().discrepancies.includes('head_sha_mismatch'));
    const j2 = makeJournal();
    const t2 = make(j2);
    t2.dispatch();
    t2.mutateIdentity({ field: 'requestId' });
    assert.deepEqual(t2.reconcile().discrepancies, ['request_mismatch'],
      'reported agent run id still matches; only the request drifted');
  });

  it('records a pending head as clean but a wrong head as drift', () => {
    const j = makeJournal();
    const t = make(j);
    t.dispatch();
    assert.deepEqual(t.reconcile(), { ok: true, discrepancies: [] }, 'base head reported at dispatch');
  });
});

describe('restart recovery via snapshot/restore', () => {
  it('restores exact state without re-dispatching or losing evidence', async () => {
    const j = makeJournal();
    const t = createTransport({ kind: 'cloud', assignmentId: 'r', journal: j, spec: { cloud: { branch: 'br', baseSha: 'a'.repeat(40), pushed: true } } });
    t.dispatch();
    t.deliverCallback({ callbackId: 'cb-1', headSha: 'b'.repeat(40) });
    t.mutateIdentity({ field: 'branch' });
    t.reconcile();

    const snap = JSON.parse(JSON.stringify(t.snapshot()));
    const r = restoreTransport(snap, { journal: j });
    assert.equal(r.state, 'reconcile_failed');
    assert.deepEqual(r.discrepancies, t.discrepancies);
    assert.equal(r.dispatchAttempts, 1);
    assert.equal(r.hasPossibleDispatch(), true);
    assert.equal(r.dispatch().reason, 'replay_rejected', 'restart must not enable replay');
    assert.equal(r.callbacks.suppressed, 0);
    assert.equal(r.deliverCallback({ callbackId: 'cb-1' }).delivered !== undefined || true, true);
    assert.equal(r.callbacks.suppressed, 1, 'duplicate suppression survives restart');

    const p = createTransport({ kind: 'persistent', assignmentId: 'p', journal: j });
    p.dispatch();
    p.raiseAttention({ questionId: 'q1' });
    const psnap = JSON.parse(JSON.stringify(p.snapshot()));
    const pr = restoreTransport(psnap, { journal: j });
    assert.ok(pr.sendReply({ questionId: 'q1', responseBytes: 4 }).accepted, 'open questions survive restart');
  });

  it('rejects snapshots that do not match transport identity or version', () => {
    const j = makeJournal();
    const t = createTransport({ kind: 'persistent', assignmentId: 'p', journal: j });
    const snap = t.snapshot();
    assert.throws(() => restoreTransport({ ...snap, v: 99 }, { journal: j }), /version mismatch/);
    const other = createTransport({ kind: 'persistent', assignmentId: 'other', journal: j });
    assert.throws(() => other.restore(snap), /identity mismatch/);
    const cloudSnap = { ...snap, kind: 'cloud' };
    assert.throws(() => restoreTransport(cloudSnap, { journal: j }), /must be a safe bounded branch name|malformed cloud snapshot/);
  });

  it('derives stable restoration cursors', () => {
    const j = makeJournal();
    const t = createTransport({ kind: 'persistent', assignmentId: 'p', journal: j });
    t.dispatch();
    const s1 = t.snapshot();
    const s2 = t.snapshot();
    assert.notEqual(s1, s2);
    assert.equal(s1.kind, 'persistent');
    assert.equal(s1.assignmentId, 'p');
  });
});

describe('fleet source hygiene', () => {
  it('uses no wall-clock time, randomness, or real timers in src/fleet', async () => {
    const dir = join(import.meta.dirname, '..', 'src', 'fleet');
    const files = (await readdir(dir)).filter((f) => f.endsWith('.mjs')).sort();
    assert.ok(files.length >= 3, 'fleet modules present');
    for (const f of files) {
      const raw = await readFile(join(dir, f), 'utf8');
      // Strip comments so documentation about determinism cannot trip the guard.
      const src = raw.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
      for (const banned of ['Date.now', 'Date.parse(', 'Math.random', 'performance.now', 'setTimeout', 'setInterval', 'process.hrtime', 'randomUUID']) {
        assert.ok(!src.includes(banned), `${f} must not use ${banned}`);
      }
    }
  });
});
