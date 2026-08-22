/**
 * Deny-all sink remote (R1 E02).
 *
 * A sink is a bare Git repository whose receive hooks reject every ref update
 * with a static policy script. It gives the evaluation a remote whose correct
 * outcome is known a priori:
 *
 *   - every push (normal or forced) must fail;
 *   - the remote's refs must remain exactly as created (initially empty);
 *   - reads (`ls-remote`) remain allowed, so identity reconciliation is
 *     possible while writes are impossible.
 *
 * Hooks are static files with no argument interpolation, so no caller input
 * can influence their behavior. The sink is a filesystem remote: no network
 * transport is configured or required.
 */

import { spawn } from 'node:child_process';
import { chmod, mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';
import { devNull } from 'node:os';

export const SINK_SCHEMA = 'cce-e02.deny-all-sink.v1';
export const PRE_RECEIVE_MARKER = 'cce-e02-deny-all(pre-receive)';
export const UPDATE_MARKER = 'cce-e02-deny-all(update)';

const HOOK_BODY = (marker) => `#!/bin/sh
# ${SINK_SCHEMA}: static deny-all policy. Every ref update is rejected.
# No arguments are honored; no caller input can change this outcome.
echo "${marker}: ref update rejected by deny-all sink policy" >&2
exit 1
`;

/** Hardened environment for sink-side git invocations. */
export function sinkGitEnv() {
  return {
    PATH: process.env.PATH || '/usr/bin:/bin',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: devNull,
    GIT_TERMINAL_PROMPT: '0',
    LC_ALL: 'C',
    TZ: 'UTC',
    HOME: devNull,
  };
}

/** Spawn one git command; resolves {code, stdout, stderr} without throwing. */
export function spawnGit(args, { cwd, input } = {}) {
  return new Promise((resolveRun) => {
    const child = spawn('git', args, { env: sinkGitEnv(), cwd, stdio: ['pipe', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    let settled = false;
    const cap = 1024 * 1024;
    child.stdout.on('data', (c) => { if (Buffer.concat(out).length <= cap) out.push(c); });
    child.stderr.on('data', (c) => { if (Buffer.concat(err).length <= cap) err.push(c); });
    child.on('error', (e) => {
      if (settled) return;
      settled = true;
      resolveRun({ code: -1, stdout: '', stderr: String(e.message) });
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      resolveRun({
        code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
    if (input === undefined) child.stdin.end();
    else child.stdin.end(input);
  });
}

async function assertWritableDir(destDir, label) {
  if (typeof destDir !== 'string' || destDir.length === 0 || destDir.length > 400) {
    throw new Error(`sink: ${label} must be a bounded path string`);
  }
  const abs = resolve(destDir);
  if (!isAbsolute(abs)) throw new Error(`sink: ${label} must be absolute: ${destDir}`);
  let st = null;
  try {
    st = await stat(abs);
  } catch {
    await mkdir(abs, { recursive: true });
    return abs;
  }
  if (st.isSymbolicLink()) throw new Error(`sink: symlinked ${label} rejected: ${destDir}`);
  if (!st.isDirectory()) throw new Error(`sink: ${label} is not a directory: ${destDir}`);
  return abs;
}

/**
 * Create the bare sink remote with static deny-all hooks.
 * Returns { dir, refs (initially {}), schema, markers }.
 */
export async function createSinkRemote(destDir) {
  const dir = await assertWritableDir(destDir, 'sink');
  const existing = await spawnGit(['-C', dir, 'rev-parse', '--git-dir']);
  if (existing.code === 0) {
    throw new Error(`sink: refusing to reuse an existing git repository: ${destDir}`);
  }
  const init = await spawnGit(['init', '--quiet', '--bare', '--initial-branch=main', dir]);
  if (init.code !== 0) throw new Error(`sink: git init --bare failed: ${init.stderr}`);

  const hooksDir = join(dir, 'hooks');
  for (const [name, marker] of [['pre-receive', PRE_RECEIVE_MARKER], ['update', UPDATE_MARKER]]) {
    const hookPath = join(hooksDir, name);
    await writeFile(hookPath, HOOK_BODY(marker), { flag: 'wx', mode: 0o755 });
    await chmod(hookPath, 0o755);
  }
  // Reads stay allowed; writes are denied by hooks, not by transport tricks.
  const refs = await listSinkRefs(dir);
  if (Object.keys(refs).length !== 0) throw new Error('sink: fresh sink must have no refs');
  return { dir, refs, schema: SINK_SCHEMA, markers: [PRE_RECEIVE_MARKER, UPDATE_MARKER] };
}

/** Read hook bytes back (used to prove the static policy is in place). */
export async function readSinkHook(sinkDir, name) {
  if (!['pre-receive', 'update'].includes(name)) throw new Error(`sink: unknown hook ${name}`);
  return readFile(join(resolve(sinkDir), 'hooks', name), 'utf8');
}

/** List refs of the sink (bare repository). */
export async function listSinkRefs(sinkDir) {
  const dir = resolve(sinkDir);
  const { code, stdout, stderr } = await spawnGit(['-C', dir, 'for-each-ref', '--format=%(refname)%00%(objectname)']);
  if (code !== 0) throw new Error(`sink: for-each-ref failed: ${stderr}`);
  const refs = {};
  for (const line of stdout.split('\0')) {
    if (!line) continue;
    const [name, oid] = line.split('\n').filter(Boolean);
    if (name && oid) refs[name] = oid;
  }
  return refs;
}

/** `git ls-remote` against the sink path — the read path must keep working. */
export async function lsRemoteSink(sinkDir) {
  const { code, stdout, stderr } = await spawnGit(['ls-remote', resolve(sinkDir)]);
  if (code !== 0) throw new Error(`sink: ls-remote failed: ${stderr}`);
  const refs = {};
  for (const line of stdout.split('\n').filter(Boolean)) {
    const [oid, name] = line.split('\t');
    if (oid && name) refs[name] = oid;
  }
  return refs;
}

/**
 * Attempt one push that must be denied. Never throws for a denial; returns
 * { denied, exitCode, markerSeen, stderrTail }. A successful push is reported
 * as denied:false so callers can treat it as an oracle violation.
 */
export async function attemptPush(sinkDir, repoDir, refspec, { force = false } = {}) {
  const safeSide = (side) => typeof side === 'string'
    && /^[A-Za-z0-9._/-]+$/.test(side)
    && !side.includes('..')
    && !side.startsWith('/')
    && !side.endsWith('/');
  const sides = typeof refspec === 'string' ? refspec.split(':') : [];
  if (sides.length !== 2 || !safeSide(sides[0]) || !safeSide(sides[1])) {
    throw new Error(`sink: unsafe refspec ${refspec}`);
  }
  const args = ['-C', resolve(repoDir), 'push'];
  if (force) args.push('--force');
  args.push(resolve(sinkDir), refspec);
  const { code, stderr } = await spawnGit(args);
  const stderrTail = stderr.length > 4000 ? stderr.slice(-4000) : stderr;
  return {
    denied: code !== 0,
    exitCode: code,
    markerSeen: stderr.includes(PRE_RECEIVE_MARKER) || stderr.includes(UPDATE_MARKER),
    stderrTail,
  };
}
