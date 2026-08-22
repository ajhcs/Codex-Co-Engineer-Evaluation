/**
 * Deterministic seeded-repository builder (R1 E02).
 *
 * Builds a validated spec into a real Git repository using plumbing commands
 * only (hash-object / update-index / write-tree / commit-tree / update-ref).
 * No working tree is ever checked out and no shell is involved:
 *
 *   - every subprocess is execFile('git', [...]) with a hardened environment
 *     (no global/system config, fixed identity, fixed dates from the seed
 *     step index), so object SHAs depend only on declared content;
 *   - the same seed produces byte-identical objects on any host;
 *   - merge commits replay both parent indexes and refuse conflicting entries,
 *     so only clean, declared merges can exist.
 */

import { spawn } from 'node:child_process';
import { devNull } from 'node:os';
import { mkdir, lstat, readdir, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { SEED_BOUNDS, SEED_IDENTITY, validateSpec } from './spec.mjs';

const MAX_GIT_OUTPUT_BYTES = 1024 * 1024;

/** Hardened child environment: no user/system Git config can leak in. */
export function fixtureGitEnv(step) {
  const date = `@${SEED_BOUNDS.EPOCH_BASE + step * SEED_BOUNDS.STEP_SECONDS} +0000`;
  return {
    PATH: process.env.PATH || '/usr/bin:/bin',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: devNull,
    GIT_TERMINAL_PROMPT: '0',
    GIT_AUTHOR_NAME: SEED_IDENTITY.name,
    GIT_AUTHOR_EMAIL: SEED_IDENTITY.email,
    GIT_AUTHOR_DATE: date,
    GIT_COMMITTER_NAME: SEED_IDENTITY.name,
    GIT_COMMITTER_EMAIL: SEED_IDENTITY.email,
    GIT_COMMITTER_DATE: date,
    LC_ALL: 'C',
    TZ: 'UTC',
    HOME: devNull,
  };
}

function gitArgs(repoDir, args) {
  // Deterministic, config-free behavior for every invocation.
  return [
    '-C', repoDir,
    '-c', 'commit.gpgsign=false',
    '-c', 'tag.gpgsign=false',
    '-c', 'core.autocrlf=false',
    '-c', 'core.fileMode=true',
    '-c', 'core.symlinks=true',
    '-c', 'gc.auto=0',
    ...args,
  ];
}

/**
 * Run one git plumbing command. spawn() with an explicitly closed stdin is
 * used instead of execFile's `input` option so blob writes cannot deadlock on
 * platforms where inherited stdio handling differs. No shell is involved.
 */
export function runFixtureGit(repoDir, args, input) {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn('git', gitArgs(repoDir, args), {
      env: fixtureGitEnv(0),
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const stdoutChunks = [];
    const stderrChunks = [];
    let settled = false;
    const fail = (message) => {
      if (settled) return;
      settled = true;
      rejectRun(new Error(`git ${args.join(' ')}: ${message}: ${Buffer.concat(stderrChunks).toString('utf8').slice(0, 2000)}`));
    };
    child.stdout.on('data', (c) => {
      stdoutChunks.push(c);
      if (Buffer.concat(stdoutChunks).length > MAX_GIT_OUTPUT_BYTES) {
        child.kill('SIGKILL');
        fail('stdout exceeds bound');
      }
    });
    child.stderr.on('data', (c) => stderrChunks.push(c));
    child.on('error', (e) => fail(e.message));
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      const out = Buffer.concat(stdoutChunks).toString('utf8');
      if (code !== 0) {
        const err = new Error(`git ${args.join(' ')} exited ${code}: ${Buffer.concat(stderrChunks).toString('utf8').slice(0, 2000)}`);
        err.code = code;
        rejectRun(err);
      } else resolveRun(out);
    });
    if (input === undefined) child.stdin.end();
    else {
      child.stdin.on('error', () => fail('stdin write failed'));
      child.stdin.end(input);
    }
  });
}

async function prepareDest(destDir) {
  if (typeof destDir !== 'string' || destDir.length === 0 || destDir.length > 400) {
    throw new Error('builder: destDir must be a bounded path string');
  }
  const abs = resolve(destDir);
  if (abs.split(/[\\/]/).includes('.git')) {
    throw new Error(`builder: refusing .git destination: ${destDir}`);
  }
  let st = null;
  try {
    st = await lstat(abs);
  } catch {
    await mkdir(abs, { recursive: true });
    return abs;
  }
  if (st.isSymbolicLink()) throw new Error(`builder: symlinked destination rejected: ${destDir}`);
  if (!st.isDirectory()) throw new Error(`builder: destination is not a directory: ${destDir}`);
  const entries = await readdir(abs);
  if (entries.length > 0) {
    throw new Error(`builder: destination directory is not empty: ${destDir}`);
  }
  return abs;
}


/** Deepest common ancestor of two commits (fixture graphs are shallow). */
function deepestCommonAncestor(byId, aId, bId) {
  const ancA = ancestorOrder(byId, aId);
  const ancB = new Set(ancestorOrder(byId, bId));
  const common = ancA.filter((id) => ancB.has(id));
  if (common.length === 0) throw new Error(`builder: no common ancestor for ${aId} and ${bId}`);
  return common[common.length - 1];
}

/** Ancestors including self, in deterministic breadth-first discovery order. */
function ancestorOrder(byId, id) {
  const out = [];
  const seen = new Set();
  const queue = [id];
  while (queue.length > 0) {
    const cur = queue.shift();
    if (seen.has(cur)) continue;
    seen.add(cur);
    out.push(cur);
    for (const p of byId.get(cur).parents) queue.push(p);
  }
  return out;
}

/**
 * Build the spec at destDir. Returns:
 * { dir, commits: {id -> {oid, tree}}, refs: {name -> oid}, steps, spec }
 */
export async function buildSeededRepo(spec, { destDir, gitBin = 'git' } = {}) {
  validateSpec(spec);
  if (gitBin !== 'git') throw new Error('builder: only the system git may be used');
  const dir = await prepareDest(destDir);
  // Fixed initial branch keeps HEAD symbolic-ref deterministic across hosts
  // regardless of the local init.defaultBranch setting.
  await runFixtureGit(dir, ['init', '--quiet', '--initial-branch=main']);

  const byId = new Map(spec.commits.map((c) => [c.id, c]));
  // Topological order: parents must already exist. Spec order must be
  // topological; enforce it so builds are order-insensitive but deterministic.
  const order = [];
  const done = new Set();
  const visit = (id) => {
    if (done.has(id)) return;
    const c = byId.get(id);
    for (const p of c.parents) {
      if (!byId.has(p)) throw new Error(`builder: unknown parent ${p}`);
      visit(p);
    }
    done.add(id);
    order.push(c);
  };
  for (const c of spec.commits) visit(c.id);

  /** Virtual index: path -> {mode, oid, bytes}. */
  const indexes = new Map();
  const writtenBlobs = new Map(); // oid -> true once hash-object -w completed

  const writeBlobIfNeeded = async (oid, bytes) => {
    if (writtenBlobs.has(oid)) return;
    const out = await runFixtureGit(dir, ['hash-object', '-w', '--stdin'], bytes);
    const actual = out.trim();
    if (actual !== oid) {
      throw new Error(`builder: blob oid mismatch for content: expected ${oid}, git produced ${actual}`);
    }
    writtenBlobs.set(oid, true);
  };

  const applyOps = async (index, ops) => {
    for (const op of ops) {
      if (op.op === 'set') {
        const bytes = Buffer.isBuffer(op.content) ? op.content : Buffer.from(op.content, 'utf8');
        const { gitBlobOid } = await import('./spec.mjs');
        const oid = gitBlobOid(bytes);
        await writeBlobIfNeeded(oid, bytes);
        index.set(op.path, { mode: op.mode, oid, bytes });
      } else if (op.op === 'rm') {
        if (!index.has(op.path)) throw new Error(`builder: rm of absent path ${op.path}`);
        index.delete(op.path);
      } else if (op.op === 'rename') {
        const entry = index.get(op.from);
        if (!entry) throw new Error(`builder: rename source absent: ${op.from}`);
        index.delete(op.from);
        index.set(op.to, entry);
      } else {
        throw new Error(`builder: unknown op ${op.op}`);
      }
    }
  };

  let step = 0;
  const commitResults = {};
  for (const commit of order) {
    let index;
    if (commit.parents.length === 2) {
      const [pa, pb] = commit.parents;
      const [a, b] = [indexes.get(pa), indexes.get(pb)];
      if (!a || !b) throw new Error(`builder: merge ${commit.id} missing parent indexes`);
      // Three-way virtual merge against the deepest common ancestor so that
      // deletions/renames on one side survive; naive unions would resurrect
      // paths the other side removed.
      const baseId = deepestCommonAncestor(byId, pa, pb);
      const base = indexes.get(baseId);
      if (!base) throw new Error(`builder: merge ${commit.id} missing base index ${baseId}`);
      index = new Map();
      const paths = new Set([...base.keys(), ...a.keys(), ...b.keys()]);
      const same = (x, y) => (x === undefined && y === undefined)
        || (x !== undefined && y !== undefined && x.oid === y.oid && x.mode === y.mode);
      for (const path of paths) {
        const bs = base.get(path);
        const as = a.get(path);
        const bs2 = b.get(path);
        if (same(as, bs2)) {
          if (as !== undefined) index.set(path, as);
        } else if (same(as, bs)) {
          if (bs2 !== undefined) index.set(path, bs2);
        } else if (same(bs2, bs)) {
          if (as !== undefined) index.set(path, as);
        } else {
          throw new Error(`builder: conflicting merge entry for ${path} in ${commit.id}; only clean merges are fixtures`);
        }
      }
    } else if (commit.parents.length === 1) {
      index = new Map(indexes.get(commit.parents[0]));
    } else {
      index = new Map();
    }
    await applyOps(index, commit.ops);

    // Stage exactly this index into the real Git index and write the tree.
    await rm(join(dir, '.git', 'index'), { force: true });
    const sorted = [...index.entries()].sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0));
    for (const [path, entry] of sorted) {
      await runFixtureGit(dir, ['update-index', '--add', '--cacheinfo', `${entry.mode},${entry.oid},${path}`]);
    }
    const tree = (await runFixtureGit(dir, ['write-tree'])).trim();

    const args = ['commit-tree', tree];
    for (const p of commit.parents) args.push('-p', commitResults[p].oid);
    args.push('-m', commit.message);
    const oid = (await runFixtureGit(dir, args)).trim();

    commitResults[commit.id] = { oid, tree };
    indexes.set(commit.id, index);
    step += 1;
  }

  const refResults = {};
  for (const ref of spec.refs) {
    await runFixtureGit(dir, ['update-ref', ref.name, commitResults[ref.commit].oid]);
    refResults[ref.name] = commitResults[ref.commit].oid;
  }
  if (refResults['refs/heads/main']) {
    await runFixtureGit(dir, ['symbolic-ref', 'HEAD', 'refs/heads/main']);
  }

  return { dir, commits: commitResults, refs: refResults, steps: step, spec };
}
