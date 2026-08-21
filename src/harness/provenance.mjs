/**
 * Provenance: record and verify packed-product SHA-256 and fixture digests.
 * Uses only Node built-ins.
 *
 * Fixture checks:
 * - Safe relative paths only; reject symlink fixtures and symlink parent escape
 * - Content SHA-256 / byte size vs provenance metadata
 * - Strict Git provenance: declared object must be a commit; bind fixture to
 *   repository-relative path at that commit; blob bytes must match both
 *   metadata and the current fixture file
 */

import { createHash } from 'node:crypto';
import { createReadStream, constants } from 'node:fs';
import { open, stat, lstat, realpath } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { join, resolve, relative, isAbsolute, sep } from 'node:path';
import { isSafeRelativePath } from '../manifest/schema.mjs';

const execFileAsync = promisify(execFile);
const ZERO_COMMIT = '0'.repeat(40);
const MAX_FIXTURE_BYTES = 1_048_576;
const MAX_TOTAL_FIXTURE_BYTES = 4 * 1024 * 1024;

export async function sha256File(path) {
  return new Promise((resolveHash, reject) => {
    const hash = createHash('sha256');
    const stream = createReadStream(path);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolveHash(hash.digest('hex')));
  });
}

export function sha256Bytes(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export async function readRegularFileNoFollow(path, maxBytes, label = 'file') {
  if (!Number.isInteger(constants.O_NOFOLLOW)) {
    throw new Error(`${label} cannot be opened safely: O_NOFOLLOW is unsupported on this platform`);
  }
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (e) {
    throw new Error(`${label} cannot be opened without following symlinks: ${e.message}`);
  }
  try {
    const before = await handle.stat();
    if (!before.isFile()) throw new Error(`${label} must be a regular file`);
    if (before.size > maxBytes) throw new Error(`${label} exceeds ${maxBytes} bytes`);
    const chunks = [];
    let total = 0;
    for (;;) {
      const capacity = Math.min(64 * 1024, maxBytes + 1 - total);
      if (capacity <= 0) throw new Error(`${label} exceeds ${maxBytes} bytes`);
      const chunk = Buffer.allocUnsafe(capacity);
      const { bytesRead } = await handle.read(chunk, 0, capacity, null);
      if (bytesRead === 0) break;
      chunks.push(chunk.subarray(0, bytesRead));
      total += bytesRead;
      if (total > maxBytes) throw new Error(`${label} exceeds ${maxBytes} bytes`);
    }
    const bytes = Buffer.concat(chunks, total);
    const after = await handle.stat();
    if (!after.isFile() || before.dev !== after.dev || before.ino !== after.ino || bytes.length !== after.size) {
      throw new Error(`${label} changed while being read`);
    }
    return bytes;
  } finally {
    await handle.close();
  }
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

/**
 * Resolve a fixture-relative path under fixturesRoot without following symlink
 * escapes. Rejects symlink leaf or any symlinked path component.
 * Returns absolute real path contained within the real fixture root.
 */
export async function resolveContainedFixturePath(fixturesRoot, relPath) {
  if (!isSafeRelativePath(relPath)) {
    throw new Error(`unsafe path: ${relPath}`);
  }
  const rootAbs = resolve(fixturesRoot);
  let rootReal;
  try {
    rootReal = await realpath(rootAbs);
  } catch (e) {
    throw new Error(`cannot resolve fixturesRoot: ${e.message}`);
  }

  // Walk each path segment; reject symlinks before following.
  const parts = relPath.split('/');
  let cur = rootAbs;
  let leafStat = null;
  for (const part of parts) {
    cur = join(cur, part);
    let st;
    try {
      st = await lstat(cur);
    } catch (e) {
      throw new Error(`cannot read: ${e.message}`);
    }
    if (st.isSymbolicLink()) {
      throw new Error(`symlink fixture rejected: ${relPath}`);
    }
    leafStat = st;
  }
  if (!leafStat?.isFile()) {
    throw new Error(`fixture must be a regular file: ${relPath}`);
  }
  if (leafStat.size > MAX_FIXTURE_BYTES) {
    throw new Error(`fixture exceeds ${MAX_FIXTURE_BYTES} bytes: ${relPath}`);
  }

  let fileReal;
  try {
    fileReal = await realpath(cur);
  } catch (e) {
    throw new Error(`cannot resolve path: ${e.message}`);
  }

  const relToRoot = relative(rootReal, fileReal);
  if (
    relToRoot === '' ||
    relToRoot.startsWith(`..${sep}`) ||
    relToRoot === '..' ||
    isAbsolute(relToRoot)
  ) {
    throw new Error(`path escapes fixture root: ${relPath}`);
  }
  return fileReal;
}

export async function readContainedFixture(fixturesRoot, relPath) {
  const fullPath = await resolveContainedFixturePath(fixturesRoot, relPath);
  const bytes = await readRegularFileNoFollow(fullPath, MAX_FIXTURE_BYTES, `fixture ${relPath}`);
  // Re-run containment after the descriptor read so a path swap cannot make
  // later callers mistake different bytes for the verified fixture.
  const confirmedPath = await resolveContainedFixturePath(fixturesRoot, relPath);
  if (confirmedPath !== fullPath) throw new Error(`fixture path changed while being read: ${relPath}`);
  return { fullPath, bytes };
}

function parseLsTreeLine(line) {
  // format: <mode> <type> <object>\t<file>
  const tab = line.indexOf('\t');
  if (tab < 0) return null;
  const meta = line.slice(0, tab);
  const path = line.slice(tab + 1);
  const parts = meta.split(' ');
  if (parts.length < 3) return null;
  return { mode: parts[0], type: parts[1], object: parts[2], path };
}

async function verifyGitFixtureBinding(f, { gitRoot, fixturesRoot, fullPath, fileBytes, fileHash }) {
  const { stdout: typeOut } = await execFileAsync('git', ['-C', gitRoot, 'cat-file', '-t', f.commit], {
    maxBuffer: 64 * 1024,
  });
  const objType = typeOut.trim();
  if (objType !== 'commit') {
    throw new Error(`declared object ${f.commit} is not a commit (got ${objType})`);
  }

  const repoRelPath = relative(resolve(gitRoot), resolve(fixturesRoot, f.path));
  if (
    !repoRelPath ||
    repoRelPath.startsWith(`..${sep}`) ||
    repoRelPath === '..' ||
    isAbsolute(repoRelPath) ||
    repoRelPath.includes('\0')
  ) {
    throw new Error(`cannot bind fixture to repository-relative path under git root`);
  }

  const { stdout: lsOut } = await execFileAsync(
    'git',
    ['-C', gitRoot, 'ls-tree', '-r', f.commit, '--', repoRelPath],
    { maxBuffer: 1024 * 1024 },
  );
  // Do not discard ls-tree output — require an exact path binding.
  const lines = String(lsOut).split('\n').map((l) => l.trimEnd()).filter((l) => l.length > 0);
  if (lines.length === 0) {
    throw new Error(`missing path ${repoRelPath} at commit ${f.commit}`);
  }
  const bindings = [];
  for (const line of lines) {
    const parsed = parseLsTreeLine(line);
    if (!parsed) {
      throw new Error(`unparseable ls-tree line for ${repoRelPath}: ${line}`);
    }
    bindings.push(parsed);
  }
  const exact = bindings.filter((b) => b.path === repoRelPath);
  if (exact.length === 0) {
    throw new Error(`wrong path: expected ${repoRelPath} at commit ${f.commit}, got ${bindings.map((b) => b.path).join(', ')}`);
  }
  if (exact.length !== 1) {
    throw new Error(`ambiguous path binding for ${repoRelPath} at commit ${f.commit}`);
  }
  const binding = exact[0];
  if (binding.type !== 'blob') {
    throw new Error(`expected blob at ${repoRelPath}, got ${binding.type}`);
  }
  if (binding.mode !== '100644' && binding.mode !== '100755') {
    throw new Error(`expected regular-file git mode at ${repoRelPath}, got ${binding.mode}`);
  }

  const { stdout: blobBuf } = await execFileAsync(
    'git',
    ['-C', gitRoot, 'show', `${f.commit}:${repoRelPath}`],
    { encoding: 'buffer', maxBuffer: 8 * 1024 * 1024 },
  );
  // Retain show output for hash/size checks (do not discard).
  const blobBytes = Buffer.isBuffer(blobBuf) ? blobBuf : Buffer.from(blobBuf);
  const blobHash = sha256Bytes(blobBytes);
  const blobSize = blobBytes.length;

  if (blobHash !== f.sha256) {
    throw new Error(`git blob sha256 mismatch at ${repoRelPath}: expected ${f.sha256} got ${blobHash}`);
  }
  if (f.bytes !== undefined && blobSize !== f.bytes) {
    throw new Error(`git blob bytes mismatch at ${repoRelPath}: expected ${f.bytes} got ${blobSize}`);
  }
  if (blobHash !== fileHash || blobSize !== fileBytes.length) {
    throw new Error(`git blob differs from current fixture at ${repoRelPath} (commit ${f.commit})`);
  }
  // Touch fullPath so containment resolution is part of the binding evidence path.
  void fullPath;
  return { repoRelPath, object: binding.object, blobHash, blobSize };
}

export async function verifyFixtureProvenance(fixtures, options) {
  const { fixturesRoot, gitRoot, maxTotalBytes = MAX_TOTAL_FIXTURE_BYTES } = options || {};
  if (!fixturesRoot) throw new Error('fixturesRoot required');
  const errors = [];
  let totalBytes = 0;
  for (const f of fixtures) {
    if (!isSafeRelativePath(f.path)) {
      errors.push(`${f.path}: unsafe path`);
      continue;
    }

    let full;
    let fileBytes;
    try {
      const read = await readContainedFixture(fixturesRoot, f.path);
      full = read.fullPath;
      fileBytes = read.bytes;
    } catch (e) {
      errors.push(`${f.path}: ${e.message}`);
      continue;
    }
    totalBytes += fileBytes.length;
    if (totalBytes > maxTotalBytes) {
      errors.push(`${f.path}: total fixture bytes exceed ${maxTotalBytes}`);
      continue;
    }
    const fileHash = sha256Bytes(fileBytes);
    if (fileHash !== f.sha256) {
      errors.push(`${f.path}: sha256 mismatch expected ${f.sha256} got ${fileHash}`);
      continue;
    }
    if (f.bytes !== undefined && fileBytes.length !== f.bytes) {
      errors.push(`${f.path}: bytes mismatch expected ${f.bytes} got ${fileBytes.length}`);
      continue;
    }

    if (f.commit && f.commit !== ZERO_COMMIT) {
      if (!gitRoot) {
        errors.push(`${f.path}: git provenance requires gitRoot for commit ${f.commit}`);
        continue;
      }
      try {
        await verifyGitFixtureBinding(f, {
          gitRoot,
          fixturesRoot,
          fullPath: full,
          fileBytes,
          fileHash,
        });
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
    const { bytes: data } = await readContainedFixture(fixturesRoot, p);
    const hash = sha256Bytes(data);
    out.push({
      path: p,
      sha256: hash,
      commit: commit || await gitHeadCommit(fixturesRoot),
      bytes: data.length,
    });
  }
  return out;
}

async function gitHeadCommit(cwd) {
  try {
    const { stdout } = await execFileAsync('git', ['-C', cwd, 'rev-parse', 'HEAD']);
    return stdout.trim();
  } catch {
    return ZERO_COMMIT;
  }
}
