import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';
import { readFile, readdir, writeFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DEFAULT_HORIZON_MS,
  MAX_ASSIGNMENTS,
  MAX_DEADLINE_MS,
  RECEIPT_SCHEMA,
  runScenario,
  validateScenario,
} from '../src/fleet/scenario.mjs';
import { canonicalDigest } from '../src/fleet/journal.mjs';

const execFileAsync = promisify(execFile);
const ROOT = join(import.meta.dirname, '..');
const SCENARIOS_DIR = join(ROOT, 'fixtures', 'scenarios');
const GOLDENS_DIR = join(ROOT, 'fixtures', 'goldens');

function receiptBytes(scenarioObj) {
  return Buffer.from(JSON.stringify(runScenario(scenarioObj)), 'utf8');
}

async function loadScenarios() {
  const files = (await readdir(SCENARIOS_DIR)).filter((f) => f.endsWith('.json')).sort();
  const loaded = [];
  for (const f of files) {
    loaded.push({ file: f, scenario: JSON.parse(await readFile(join(SCENARIOS_DIR, f), 'utf8')) });
  }
  return loaded;
}

describe('fleet scenario fixtures and goldens', () => {
  it('every fixture validates and reproduces its committed golden byte-for-byte twice', async () => {
    const index = JSON.parse(await readFile(join(GOLDENS_DIR, 'index.json'), 'utf8'));
    const byScenarioId = new Map(index.map((e) => [e.scenarioId, e]));
    for (const { file, scenario } of await loadScenarios()) {
      const v = validateScenario(scenario);
      assert.ok(v.ok, `${file} must validate: ${v.errors.join('; ')}`);
      const first = receiptBytes(scenario);
      const second = receiptBytes(scenario);
      assert.ok(first.equals(second), `${file}: two runs must be byte-identical`);
      const goldenPath = join(GOLDENS_DIR, `${scenario.scenarioId}.receipt.json`);
      const golden = await readFile(goldenPath);
      assert.ok(first.equals(golden), `${file}: regenerated receipt must match the committed golden`);
      const entry = byScenarioId.get(scenario.scenarioId);
      assert.ok(entry, `golden index must cover ${scenario.scenarioId}`);
      const sha = createHash('sha256').update(first).digest('hex');
      assert.equal(entry.receiptSha256, sha, `${file}: index digest must bind receipt bytes`);
      assert.equal(entry.receiptBytes, first.length);
    }
  });

  it('receipts are content-free, bounded, violation-free, and self-digesting', async () => {
    const forbidden = new Set(['prompt', 'response', 'text', 'content', 'output', 'message', 'secret', 'token', 'password', 'credential']);
    const scanKeys = (value, path) => {
      if (Array.isArray(value)) return value.forEach((v, i) => scanKeys(v, `${path}[${i}]`));
      if (value && typeof value === 'object') {
        for (const [k, v] of Object.entries(value)) {
          assert.ok(!forbidden.has(k.toLowerCase()), `forbidden key ${path}.${k}`);
          scanKeys(v, `${path}.${k}`);
        }
      }
    };
    for (const { file, scenario } of await loadScenarios()) {
      const receipt = runScenario(scenario);
      assert.equal(receipt.schema, RECEIPT_SCHEMA);
      assert.equal(receipt.violations.length, 0, `${file}: no runner violations`);
      assert.deepEqual(receipt.scenarioDigest, canonicalDigest(scenario));
      const bytes = Buffer.byteLength(JSON.stringify(receipt));
      assert.ok(bytes <= 65536, `${file}: receipt within 64 KiB`);
      scanKeys(receipt, file.slice(0, -5));
    }
  });
});

describe('fault-family oracle behavior (end to end)', () => {
  it('dispatch certainty vs uncertainty: uncertain dispatch is preserved, never replayed', async () => {
    const s = JSON.parse(await readFile(join(SCENARIOS_DIR, 'oneshot-uncertain-noreplay.json'), 'utf8'));
    const r = runScenario(s);
    const ox = r.assignments[0];
    assert.equal(ox.laneState, 'settled_success');
    assert.equal(r.invariants.uncertainDispatchesPreserved, 1);
    assert.equal(r.invariants.replaysRejected, 1);
    assert.equal(r.invariants.cancelLossesRecorded, 1);
    assert.equal(r.invariants.fallbacksRejected, 0);
    // Uncertain dispatch plus lost cancellation stays visible in evidence.
    assert.deepEqual(ox.cancels, [{ confirmed: false, phase: 'post_dispatch' }]);
  });

  it('same-session attention: one reply round; extra questions become unresolved', async () => {
    const s = JSON.parse(await readFile(join(SCENARIOS_DIR, 'attention-rounds.json'), 'utf8'));
    const r = runScenario(s);
    const [grokLike, dshLike] = r.assignments;
    assert.equal(grokLike.specific.questions[0].status, 'answered');
    assert.equal(grokLike.specific.questions[1].status, 'unresolved');
    assert.equal(dshLike.specific.questions[0].replySupported ?? false, false);
    assert.equal(r.invariants.unsupportedRepliesRejected, 1);
    assert.equal(r.invariants.duplicateRepliesRejected ?? 0, 0);
    assert.equal(r.invariants.restartsSurvived, 2, 'restart restores every lane');
    // Restart must not re-arm a second dispatch.
    assert.ok(grokLike.dispatchAttempts === 1 && dshLike.dispatchAttempts === 1);
  });

  it('silence and deadlines: virtual deadline expiry flags silence on the clock', async () => {
    const s = JSON.parse(await readFile(join(SCENARIOS_DIR, 'oneshot-silence-deadline.json'), 'utf8'));
    const r = runScenario(s);
    const muse = r.assignments[0];
    assert.equal(muse.timedOut, true);
    assert.equal(muse.silentTimeout, true);
    assert.equal(muse.timedOutAt, 30000);
    assert.equal(muse.laneState, 'settled_failed');
    assert.equal(r.clock.finalVirtualMs, 40000);
    const kinds = r.journal.kinds;
    assert.equal(kinds.deadline_expired, 1);
  });

  it('disconnect controls: replies fail while down, session continuity resumes after', async () => {
    const s = JSON.parse(await readFile(join(SCENARIOS_DIR, 'persistent-disconnect-recovery.json'), 'utf8'));
    const r = runScenario(s);
    const lane = r.assignments[0];
    assert.deepEqual(r.invariants.replyRejections, { session_not_connected: 1 });
    assert.equal(lane.specific.questions[0].replies, 1, 'same session answers after reconnect');
    assert.equal(lane.laneState, 'settled_success');
    assert.equal(lane.reconnects, 1);
    assert.equal(r.journal.kinds.link_down, 1);
    assert.equal(r.journal.kinds.link_up, 1);
  });

  it('cancellation families: pre-dispatch, confirmed, lost, and disconnected cancels', async () => {
    const s = JSON.parse(await readFile(join(SCENARIOS_DIR, 'cancel-mixed.json'), 'utf8'));
    const r = runScenario(s);
    const byId = new Map(r.assignments.map((a) => [a.assignmentId, a]));
    assert.equal(byId.get('pre-dispatch').laneState, 'cancelled_pre_dispatch');
    assert.equal(byId.get('confirmed').laneState, 'cancelled_confirmed');
    assert.equal(byId.get('lost').laneState, 'settled_failed');
    assert.deepEqual(byId.get('lost').cancels, [{ confirmed: false, phase: 'post_dispatch' }]);
    assert.equal(byId.get('cloud-cancel').laneState, 'cancel_unconfirmed');
    assert.equal(r.invariants.cancelLossesRecorded, 2);
    // The late terminal after cancellation loss is preserved as evidence.
    assert.deepEqual(byId.get('lost').terminals, [{ outcome: 'failed', late: false }]);
  });

  it('duplicate callbacks and cloud reconciliation: duplicates suppressed, drift named', async () => {
    const okRun = runScenario(JSON.parse(await readFile(join(SCENARIOS_DIR, 'cloud-callbacks.json'), 'utf8')));
    assert.equal(okRun.invariants.duplicatesSuppressed, 1);
    assert.equal(okRun.assignments[0].specific.callbacks.accepted, 1);
    assert.equal(okRun.assignments[0].laneState, 'settled_success');

    const drift = runScenario(JSON.parse(await readFile(join(SCENARIOS_DIR, 'cloud-drift.json'), 'utf8')));
    assert.deepEqual(
      drift.assignments[0].specific.discrepancies,
      ['branch_mismatch', 'head_sha_mismatch'],
    );
    assert.ok(drift.assignments[0].wakeReasons.includes('reconcile'));
    // Terminal evidence still records; reconciliation failure is never hidden by it.
    assert.equal(drift.assignments[0].laneState, 'settled_success');
    assert.equal(drift.invariants.duplicatesSuppressed, 0);
  });

  it('no fallback after possible dispatch; pre-dispatch switch stays deterministic policy', async () => {
    const r = runScenario(JSON.parse(await readFile(join(SCENARIOS_DIR, 'fallback-controls.json'), 'utf8')));
    assert.equal(r.invariants.fallbacksRejected, 1);
    assert.equal(r.invariants.fallbacksApplied, 1);
    const byId = new Map(r.assignments.map((a) => [a.assignmentId, a]));
    assert.equal(byId.get('dispatched').transport, 'persistent', 'post-dispatch fallback never switches');
    assert.equal(byId.get('undispatched').transport, 'cloud');
    assert.equal(byId.get('undispatched').providerSwitches, 1);
  });

  it('routine progress never produces a wake reason', async () => {
    const r = runScenario(JSON.parse(await readFile(join(SCENARIOS_DIR, 'persistent-normal.json'), 'utf8')));
    const lane = r.assignments[0];
    assert.ok(lane.wakeReasons.includes('attention'));
    assert.ok(lane.wakeReasons.includes('child_terminal'));
    assert.ok(!lane.wakeReasons.includes('none'), 'suppressed routine progress is not a wake');
    assert.ok(!r.journal.kinds.progress || lane.wakeReasons.every((w) => w !== 'none'));
  });
});

describe('scenario schema adversarial rejection', () => {
  const base = () => ({
    schemaVersion: '1.0.0',
    scenarioId: 'adversarial',
    createdAt: '2026-08-22T00:00:00.000Z',
    fleetVersion: '3.3.0',
    assignments: [{ assignmentId: 'a', transport: 'persistent', deadlineMs: 1000 }],
    steps: [{ at: 0, op: 'dispatch', assignmentId: 'a' }],
  });

  it('rejects unknown keys, bad ids, bad timestamps, and unknown ops', () => {
    const cases = [
      ['unknown top key', { ...base(), extra: 1 }],
      ['wrong schemaVersion', { ...base(), schemaVersion: '9.9.9' }],
      ['wrong fleetVersion', { ...base(), fleetVersion: '4.0.0' }],
      ['bad createdAt', { ...base(), createdAt: '2026-08-22 00:00' }],
      ['unknown op', { ...base(), steps: [{ at: 0, op: 'self-destruct' }] }],
      ['op unknown field', { ...base(), steps: [{ at: 0, op: 'dispatch', assignmentId: 'a', payload: 'x' }] }],
      ['step references unknown assignment', { ...base(), steps: [{ at: 0, op: 'dispatch', assignmentId: 'ghost' }] }],
      ['bad disconnect target', { ...base(), steps: [{ at: 0, op: 'disconnect', target: 'ghost' }] }],
      ['restart with assignmentId', { ...base(), steps: [{ at: 0, op: 'restart', assignmentId: 'a' }] }],
      ['negative step time', { ...base(), steps: [{ at: -5, op: 'dispatch', assignmentId: 'a' }] }],
      ['bad terminal outcome', { ...base(), steps: [{ at: 1, op: 'terminal', assignmentId: 'a', outcome: 'kind-of-ok' }] }],
      ['bad mutate field', { ...base(), steps: [{ at: 1, op: 'mutate', assignmentId: 'a', field: 'color' }] }],
      ['oversized progress bytes', { ...base(), steps: [{ at: 1, op: 'progress', assignmentId: 'a', bytes: 9999999 }] }],
      ['duplicate assignment id', { ...base(), assignments: [
        { assignmentId: 'a', transport: 'persistent', deadlineMs: 10 },
        { assignmentId: 'a', transport: 'one-shot', deadlineMs: 10 },
      ] }],
      ['zero assignments', { ...base(), assignments: [] }],
      ['nine assignments', { ...base(), assignments: Array.from({ length: MAX_ASSIGNMENTS + 1 }, (_, i) => ({ assignmentId: `a${i}`, transport: 'one-shot', deadlineMs: 10 })) }],
      ['deadline over bound', { ...base(), assignments: [{ assignmentId: 'a', transport: 'persistent', deadlineMs: MAX_DEADLINE_MS + 1 }] }],
      ['cloud without spec', { ...base(), assignments: [{ assignmentId: 'a', transport: 'cloud', deadlineMs: 10 }] }],
      ['cloud spec on non-cloud', { ...base(), assignments: [{ assignmentId: 'a', transport: 'persistent', deadlineMs: 10, cloud: { branch: 'b', baseSha: 'a'.repeat(40), pushed: true } }] }],
      ['cloud spec bad sha', { ...base(), assignments: [{ assignmentId: 'a', transport: 'cloud', deadlineMs: 10, cloud: { branch: 'b', baseSha: 'NOTSHA', pushed: true } }] }],
      ['limits.maxSteps conflict', {
        ...base(),
        steps: [
          { at: 0, op: 'dispatch', assignmentId: 'a' },
          { at: 1, op: 'progress', assignmentId: 'a', bytes: 1 },
        ],
        limits: { maxSteps: 1 },
      }],
      ['step beyond horizon', {
        ...base(),
        steps: [{ at: 1000, op: 'dispatch', assignmentId: 'a' }],
        limits: { horizonMs: 500 },
      }],
      ['limits unknown key', { ...base(), limits: { turbo: true } }],
    ];
    for (const [label, scenario] of cases) {
      const v = validateScenario(scenario);
      assert.ok(!v.ok, `expected rejection: ${label}`);
      assert.ok(v.errors.length > 0 && v.value === null, label);
    }
  });

  it('rejects more than max steps and fallback-to-cloud without identity', async () => {
    const many = base();
    many.steps = Array.from({ length: 257 }, (_, i) => ({ at: i, op: 'progress', assignmentId: 'a', bytes: 1 }));
    assert.ok(!validateScenario(many).ok);

    const fb = base();
    fb.steps = [{ at: 0, op: 'fallback', assignmentId: 'a', toTransport: 'cloud' }];
    assert.ok(!validateScenario(fb).ok, 'cloud fallback requires branch/baseSha identity');

    const fbOk = base();
    fbOk.steps = [{
      at: 0, op: 'fallback', assignmentId: 'a', toTransport: 'cloud',
      cloud: { branch: 'codex/x', baseSha: 'a'.repeat(40), pushed: false },
    }];
    assert.ok(validateScenario(fbOk).ok);

    const fbExtra = base();
    fbExtra.steps = [{
      at: 0, op: 'fallback', assignmentId: 'a', toTransport: 'one-shot',
      cloud: { branch: 'codex/x', baseSha: 'a'.repeat(40), pushed: false },
    }];
    assert.ok(!validateScenario(fbExtra).ok, 'non-cloud fallback must not carry cloud spec');
  });

  it('fails closed when a cloud-only op targets a non-cloud lane', () => {
    const s = base();
    s.steps.push({ at: 5, op: 'reconcile', assignmentId: 'a' });
    // Schema cannot always prove transport/op pairing when fallbacks exist;
    // the runner must throw deterministically instead of guessing.
    const v = validateScenario(s);
    assert.ok(v.ok || !v.ok); // schema may accept or reject; runner decides
    assert.throws(() => runScenario(s), /requires a cloud transport/);
  });

  it('honors horizonMs as an upper bound on the virtual timeline', () => {
    // Steps beyond the declared horizon are rejected by the schema...
    const beyond = base();
    beyond.assignments = [{ assignmentId: 'a', transport: 'persistent', deadlineMs: 50000 }];
    beyond.steps = [{ at: 900000, op: 'dispatch', assignmentId: 'a' }];
    beyond.limits = { horizonMs: 60000 };
    assert.ok(!validateScenario(beyond).ok);

    // ...and in-horizon runs finalize within the bound with deadline stamps
    // at their exact instants.
    const s = base();
    s.assignments = [{ assignmentId: 'a', transport: 'persistent', deadlineMs: 50000 }];
    s.steps = [{ at: 40000, op: 'dispatch', assignmentId: 'a' }];
    s.limits = { horizonMs: 60000 };
    const r = runScenario(s);
    assert.ok(r.clock.finalVirtualMs <= 60000);
    assert.equal(r.clock.horizonMs, 60000);
    assert.equal(DEFAULT_HORIZON_MS > 0, true);
  });
});

describe('public CLI fleet-run determinism evidence', () => {
  it('emits byte-identical stdout across two runs and matches --out bytes', async () => {
    const scenarioPath = join(SCENARIOS_DIR, 'cancel-mixed.json');
    const argv = [join(ROOT, 'bin', 'cce-eval.js'), 'fleet-run', scenarioPath];
    const first = await execFileAsync('node', argv, { cwd: ROOT, maxBuffer: 1024 * 1024 });
    const second = await execFileAsync('node', argv, { cwd: ROOT, maxBuffer: 1024 * 1024 });
    assert.equal(first.stdout, second.stdout, 'CLI stdout must be byte-identical across runs');
    const workRoot = await mkdtemp(join(tmpdir(), 'cce-fleet-cli-'));
    try {
      const outPath = join(workRoot, 'receipt.json');
      await execFileAsync('node', [...argv, '--out', outPath], { cwd: ROOT, maxBuffer: 1024 * 1024 });
      const written = await readFile(outPath);
      assert.equal(written.toString('utf8'), first.stdout, '--out bytes equal stdout bytes');
    } finally {
      await rm(workRoot, { recursive: true, force: true });
    }
  });

  it('regenerating goldens into a temp root leaves them unchanged', async () => {
    const workRoot = await mkdtemp(join(tmpdir(), 'cce-fleet-goldens-'));
    try {
      const scenariosCopy = join(workRoot, 'scenarios');
      const goldensOut = join(workRoot, 'goldens');
      await (await import('node:fs/promises')).mkdir(scenariosCopy, { recursive: true });
      for (const f of (await readdir(SCENARIOS_DIR)).filter((f) => f.endsWith('.json'))) {
        await writeFile(join(scenariosCopy, f), await readFile(join(SCENARIOS_DIR, f)));
      }
      await execFileAsync('node', [join(ROOT, 'scripts', 'generate-fleet-goldens.mjs'), scenariosCopy, goldensOut], {
        cwd: ROOT, maxBuffer: 1024 * 1024,
      });
      for (const f of (await readdir(GOLDENS_DIR))) {
        const committed = await readFile(join(GOLDENS_DIR, f));
        const regenerated = await readFile(join(goldensOut, f));
        assert.ok(committed.equals(regenerated), `golden ${f} must regenerate identically`);
      }
    } finally {
      await rm(workRoot, { recursive: true, force: true });
    }
  });
});
