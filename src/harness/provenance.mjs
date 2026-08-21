/**
 * Provenance: record and verify packed-product SHA-256 and fixture digests.
 * Uses only Node built-ins.
 */

import { createHash } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { isSafeRelativePath } from '../manifest/schema.mjs';

const execFileAsync = promisify(execFile);

export async function sha256File(path) {
  const data = await readFile(path);
  return createHash('sha256').update(data).digest('hex');
}

export function sha256Bytes(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export async function recordProductProvenance(tarballPath) {
  const hash = await sha256File(tarballPath);
  const info = await stat(tarballPath);
  return { tarballPath, tarballSha256: hash, bytes: info.size };
}

export function verifyProductProvenance(recorded, actualSha256) {
  if (!recorded || typeof recorded.tarballSha256 !== 'string') throw new Error('invalid provenance record');
  if (actualSha256 !== recorded.tarballSha256) {
    throw new Error(`product SHA-256 mismatch: expected ${recorded.tarballSha256}, got ${actualSha256}`);
  }
  return true;
}

export async function verifyFixtureProvenance(fixtures, options) {
  const { fixturesRoot, gitRoot } = options || {};
  if (!fixturesRoot) throw new Error('fixturesRoot required');
  const errors = [];
  for (const f of fixtures) {
    if (!isSafeRelativePath(f.path)) { errors.push(`${f.path}: unsafe path`); continue; }
    const full = `${fixturesRoot.replace(/\/+$/,'')}/${f.path}`;
    let fileHash;
    try { fileHash = await sha256File(full); } catch (e) { errors.push(`${f.path}: cannot read: ${e.message}`); continue; }
    if (fileHash !== f.sha256) { errors.push(`${f.path}: sha256 mismatch expected ${f.sha256} got ${fileHash}`); continue; }
    if (f.bytes !== undefined) {
      try { const s = await stat(full); if (s.size !== f.bytes) errors.push(`${f.path}: bytes mismatch expected ${f.bytes} got ${s.size}`); } catch {}
    }
    if (f.commit && gitRoot && f.commit !== '0'.repeat(40)) {
      try {
        await execFileAsync('git', ['-C', gitRoot, 'cat-file', '-t', f.commit]);
        const { stdout: ls } = await execFileAsync('git', ['-C', gitRoot, 'ls-tree', '-r', f.commit, '--', f.path]).catch(() => ({ stdout: '' }));
        void ls;
      } catch (e) {
        errors.push(`${f.path}: git provenance check failed for commit ${f.commit}: ${e.message}`);
      }
    }
  }
  if (errors.length) {
    const err = new Error(`fixture provenance failed:\n - ${errors.join('\n - ')}`);
    err.errors = errors;
    throw err;
  }
  return true;
}

export async function collectFixtureProvenance(fixturesRoot, relativePaths, commit) {
  const out = [];
  for (const p of relativePaths) {
    if (!isSafeRelativePath(p)) throw new Error(`unsafe path: ${p}`);
    const full = `${fixturesRoot.replace(/\/+$/,'')}/${p}`;
    const hash = await sha256File(full);
    const s = await stat(full);
    out.push({ path: p, sha256: hash, commit: commit || await gitHeadCommit(fixturesRoot), bytes: s.size });
  }
  return out;
}

async function gitHeadCommit(cwd) {
  try {
    const { stdout } = await execFileAsync('git', ['-C', cwd, 'rev-parse', 'HEAD']);
    return stdout.trim();
  } catch { return '0'.repeat(40); }
}
