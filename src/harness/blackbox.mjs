/**
 * Production-quality independent black-box harness.
 * Installs/executes a packed Codex-Co-Engineer artifact only through public entrypoints/tools.
 * Product internals must never be imported.
 *
 * Constraints:
 * - Uses only Node built-ins (no third-party runtime deps)
 * - Installs the exact packed artifact and executes its declared public bin, when present
 * - All I/O bounded, redact-safe (no secrets leak in output)
 * - Paths strictly validated (safe relative paths only)
 * - Deterministic, isolated per-case tmp dirs
 */

import { lstat, mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join, resolve, relative, isAbsolute } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';
import {
  readContainedFixture,
  readRegularFileNoFollow,
  sha256Bytes,
  sha256File,
} from './provenance.mjs';
import { assertValidManifest } from '../manifest/schema.mjs';

const execFileAsync = promisify(execFile);

const MAX_OUTPUT_BYTES = 64 * 1024;
const MAX_ARTIFACT_BYTES = 64 * 1024 * 1024;
const MAX_SUMMARY_BYTES = 256 * 1024;
const DEFAULT_TIMEOUT_MS = 30_000;
const ZERO_COMMIT = '0'.repeat(40);

export async function runCampaign(envelopeOrManifest, options) {
  const { tarballPath, fixturesRoot, trustedKeys, workRoot, tempParent = tmpdir() } = options || {};
  if (!tarballPath) throw new Error('tarballPath required');
  if (!fixturesRoot) throw new Error('fixturesRoot required');
  // Resolve once at the caller boundary. Per-case npm commands run from an
  // isolated work directory, so forwarding a relative path would otherwise
  // select a different artifact than the one whose digest was verified.
  const artifactPath = resolve(tarballPath);
  const fixtureRootPath = resolve(fixturesRoot);

  // Unwrap signed envelope fail-closed: require trusted keys and verify before accept.
  let manifest = envelopeOrManifest;
  const envelopeShaped = isObject(envelopeOrManifest)
    && (Object.hasOwn(envelopeOrManifest, 'manifest') || Object.hasOwn(envelopeOrManifest, 'signatures'));
  if (envelopeShaped) {
    const { verifySignedManifest } = await import('../manifest/signing.mjs');
    const r = verifySignedManifest(envelopeOrManifest, trustedKeys);
    if (!r.ok) throw new Error(`manifest signature invalid: ${r.errors.join('; ')}`);
    manifest = envelopeOrManifest.manifest;
  } else if (trustedKeyCount(trustedKeys) > 0) {
    throw new Error('signed manifest envelope required when trusted keys are configured');
  }

  assertValidManifest(manifest);
  if (envelopeShaped && manifest.fixtures.some((fixture) => fixture.commit === ZERO_COMMIT)) {
    throw new Error('signed campaigns require immutable non-zero fixture commit provenance');
  }

  // Verify fixtures provenance (content hash) before run
  const { verifyFixtureProvenance } = await import('./provenance.mjs');
  // gitRoot is parent of fixturesRoot or repo root
  let gitRoot = null;
  try {
    const { stdout } = await execFileAsync('git', ['-C', fixtureRootPath, 'rev-parse', '--show-toplevel']);
    gitRoot = stdout.trim();
  } catch {}
  await verifyFixtureProvenance(manifest.fixtures, {
    fixturesRoot: fixtureRootPath,
    gitRoot,
    maxTotalBytes: manifest.limits?.maxBytes,
  });

  const ownsRoot = !workRoot;
  const root = workRoot ? resolve(workRoot) : await mkdtemp(join(resolve(tempParent), 'cce-harness-'));
  if (!ownsRoot) await mkdir(root, { recursive: true });
  let artifactRoot = null;
  try {
    // Read exactly one bounded regular-file snapshot, verify that snapshot,
    // and install only a private staged copy. Hashing and npm never reopen the
    // caller-controlled source path as two different authorities.
    const artifactBytes = await readRegularFileNoFollow(
      artifactPath,
      MAX_ARTIFACT_BYTES,
      'product tarball',
    );
    const actualSha = sha256Bytes(artifactBytes);
    if (manifest.product?.tarballSha256 && manifest.product.tarballSha256 !== actualSha) {
      throw new Error(`product tarball SHA-256 mismatch: manifest expects ${manifest.product.tarballSha256}, got ${actualSha}`);
    }
    artifactRoot = await mkdtemp(join(root, '.cce-artifact-'));
    const stagedArtifactPath = join(artifactRoot, 'product.tgz');
    await writeFile(stagedArtifactPath, artifactBytes, { flag: 'wx', mode: 0o600 });
    if (await sha256File(stagedArtifactPath) !== actualSha) {
      throw new Error('staged product tarball digest mismatch');
    }

    const results = [];
    for (const c of manifest.cases) {
      const fixtureRecord = manifest.fixtures.find((fixture) => fixture.path === c.fixture);
      const res = await runCase(c, {
        tarballPath: stagedArtifactPath,
        artifactSha256: actualSha,
        fixtureRecord,
        fixturesRoot: fixtureRootPath,
        root,
        timeoutMs: resolveCaseTimeoutMs(c, manifest),
      });
      results.push(res);
    }

    const summary = {
      campaignId: manifest.campaignId,
      harnessVersion: manifest.harnessVersion,
      schemaVersion: manifest.schemaVersion,
      productSha256: actualSha,
      totalCases: manifest.cases.length,
      passed: results.filter(r => r.ok).length,
      failed: results.filter(r => !r.ok).length,
      results,
      // deterministic digest of results (redact-safe, bounded)
      digest: digestResults(results),
    };
    return fitSummaryToByteLimit(summary, MAX_SUMMARY_BYTES);
  } finally {
    if (artifactRoot) await rm(artifactRoot, { recursive: true, force: true });
    if (ownsRoot) await rm(root, { recursive: true, force: true });
  }
}

export function resolveCaseTimeoutMs(caseDef, manifest) {
  const requested = caseDef?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const campaignCeiling = manifest?.limits?.timeoutMs;
  return campaignCeiling === undefined ? requested : Math.min(requested, campaignCeiling);
}

export function fitSummaryToByteLimit(summary, maxBytes = MAX_SUMMARY_BYTES) {
  const serializedBytes = (value) => Buffer.byteLength(JSON.stringify(value), 'utf8');
  if (serializedBytes(summary) <= maxBytes) return summary;

  const withTextCap = (cap) => ({
    ...summary,
    results: summary.results.map((result) => {
      const bounded = { ...result };
      if (typeof bounded.error === 'string') bounded.error = boundStr(bounded.error, cap);
      if (typeof bounded.boundedOutput === 'string') bounded.boundedOutput = boundStr(bounded.boundedOutput, cap);
      return bounded;
    }),
  });

  let low = 0;
  let high = 4000;
  while (low < high) {
    const midpoint = Math.ceil((low + high) / 2);
    if (serializedBytes(withTextCap(midpoint)) <= maxBytes) low = midpoint;
    else high = midpoint - 1;
  }
  const fitted = withTextCap(low);
  if (serializedBytes(fitted) > maxBytes) {
    throw new Error('summary metadata exceeds byte bound even with empty case text');
  }
  return fitted;
}

async function runCase(caseDef, context) {
  const {
    artifactSha256,
    fixtureRecord,
    tarballPath,
    fixturesRoot,
    root,
    timeoutMs,
  } = context;
  // One case gets one wall-clock subprocess budget. Each later subprocess
  // receives only the remaining time, so init/install/execute cannot each
  // consume the full declared timeout independently.
  const deadlineAt = Date.now() + timeoutMs;
  const caseRoot = join(root, `case-${sanitizeId(caseDef.id)}`);
  await mkdir(caseRoot, { recursive: true });

  // Read one no-follow, contained fixture snapshot and bind the copied bytes
  // back to the manifest digest. This closes the verify-then-copy path swap.
  let fixtureData;
  try {
    if (!fixtureRecord) throw new Error(`missing fixture record for ${caseDef.fixture}`);
    const { bytes } = await readContainedFixture(fixturesRoot, caseDef.fixture);
    if (sha256Bytes(bytes) !== fixtureRecord.sha256) throw new Error('fixture digest changed after provenance verification');
    if (fixtureRecord.bytes !== undefined && bytes.length !== fixtureRecord.bytes) {
      throw new Error('fixture size changed after provenance verification');
    }
    fixtureData = bytes;
  } catch (e) {
    return { id: caseDef.id, ok: false, error: boundedRedacted(`fixture verification failed: ${e.message}`, 2000), boundedOutput: '' };
  }

  // Create isolated install dir per case (black-box: only via npm pack public entry)
  const workdir = join(caseRoot, 'work');
  await mkdir(workdir, { recursive: true });

  // Copy fixture into workdir (safe; path already contained)
  const fixtureDest = join(workdir, 'fixture.input');
  try {
    await writeFile(fixtureDest, fixtureData, { flag: 'wx', mode: 0o600 });
    const copied = await readRegularFileNoFollow(fixtureDest, 1_048_576, 'copied fixture');
    if (sha256Bytes(copied) !== fixtureRecord.sha256 || copied.length !== fixtureData.length) {
      throw new Error('copied fixture digest mismatch');
    }
  } catch (e) {
    return { id: caseDef.id, ok: false, error: boundedRedacted(`fixture copy failed: ${e.message}`, 2000), boundedOutput: '' };
  }

  // Write prompt to file (avoid shell injection)
  const promptPath = join(workdir, 'prompt.txt');
  await writeFile(promptPath, caseDef.prompt.slice(0, 4096), 'utf8');

  // Step 1: npm init -y + npm install <tarball> --silent (public entry only)
  // Use execFile (no shell) to avoid injection.
  let installOutput = '';
  const npmEnv = {
    ...process.env,
    // A per-case empty cache plus --offline makes the packed tarball the only
    // installation authority. Unbundled dependencies fail closed instead of
    // consulting a registry or a caller's warm npm cache.
    NPM_CONFIG_CACHE: join(caseRoot, 'npm-cache'),
  };
  try {
    await execFileAsync('npm', ['init', '-y', '--silent'], {
      cwd: workdir,
      env: npmEnv,
      timeout: remainingCaseBudgetMs(deadlineAt),
      maxBuffer: MAX_OUTPUT_BYTES,
    });
    const { stdout, stderr } = await execFileAsync(
      'npm',
      ['install', '--silent', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', tarballPath],
      {
        cwd: workdir,
        env: npmEnv,
        timeout: remainingCaseBudgetMs(deadlineAt),
        maxBuffer: MAX_OUTPUT_BYTES,
      },
    );
    installOutput = boundedRedacted((stdout || '') + (stderr || ''), 4000);
    if (await sha256File(tarballPath) !== artifactSha256) {
      throw new Error('staged product tarball changed during installation');
    }
  } catch (e) {
    const detail = `${e.message || ''}\n${e.stdout || ''}\n${e.stderr || ''}`;
    return {
      id: caseDef.id,
      ok: false,
      error: boundedRedacted(`install failed: ${detail}`, 2000),
      boundedOutput: boundedRedacted(`${installOutput}\n${detail}`, 4000),
    };
  }

  // Step 2: Discover public bin entry from installed package.json (no internal imports)
  let binPath = null;
  let packageName = null;
  try {
    // npm install records the one explicitly installed tarball as a direct dependency.
    // Resolve that exact package; never select a transitive dependency's bin.
    const rootPkg = JSON.parse(await readFile(join(workdir, 'package.json'), 'utf8'));
    const directDependencies = Object.keys(rootPkg.dependencies || {});
    if (directDependencies.length !== 1) {
      throw new Error(`expected one installed product dependency, found ${directDependencies.length}`);
    }
    [packageName] = directDependencies;
    if (!/^(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/iu.test(packageName)) {
      throw new Error(`unsafe installed package name: ${packageName}`);
    }
    const nm = join(workdir, 'node_modules');
    const installedPkgPath = join(nm, ...packageName.split('/'));
    const installedPkg = JSON.parse(await readFile(join(installedPkgPath, 'package.json'), 'utf8'));
    if (installedPkg.name !== packageName) {
      throw new Error(`installed package identity mismatch: expected ${packageName}, got ${installedPkg.name}`);
    }
    const binEntries = typeof installedPkg.bin === 'string'
      ? [[basename(packageName), installedPkg.bin]]
      : Object.entries(installedPkg.bin || {}).sort(([left], [right]) => left.localeCompare(right));
    if (binEntries.length > 0) {
      const selected = binEntries[0][1];
      if (typeof selected !== 'string' || selected.length === 0) throw new Error('invalid public bin path');
      const candidate = resolve(installedPkgPath, selected);
      const rel = relative(resolve(installedPkgPath), candidate);
      if (!rel || rel === '..' || rel.startsWith('../') || isAbsolute(rel)) {
        throw new Error(`public bin escapes installed package: ${selected}`);
      }
      binPath = candidate;
    }
  } catch (e) {
    return {
      id: caseDef.id,
      ok: false,
      error: boundedRedacted(`installed product discovery failed: ${e.message}`, 2000),
      boundedOutput: boundedRedacted(installOutput, 4000),
    };
  }

  // Step 3: Execute the exact installed package's public bin when it has one.
  // Packages without a bin still prove packed-artifact installation without
  // importing internals; later campaigns may exercise another declared public surface.
  let execOutput = '';
  let exitCode = null;
  try {
    if (binPath) {
      const { stdout, stderr } = await execFileAsync('node', [binPath, '--help'], {
        cwd: workdir,
        env: productExecutionEnv(caseRoot),
        timeout: remainingCaseBudgetMs(deadlineAt),
        maxBuffer: MAX_OUTPUT_BYTES,
      });
      execOutput = boundedRedacted((stdout || '') + (stderr || ''), 4000);
    } else {
      execOutput = boundedRedacted(`install-ok-no-public-bin:${packageName}`, 4000);
    }
    exitCode = 0;
  } catch (e) {
    // If --help fails but install succeeded, we still consider case as failed execution but harness remains black-box
    const detail = `${e.stdout || ''}${e.stderr || ''}${e.message || ''}`;
    return {
      id: caseDef.id,
      ok: false,
      error: boundedRedacted(`public entry execution failed: ${detail}`, 2000),
      boundedOutput: boundedRedacted(detail, 4000),
      exitCode: e.code ?? 1,
    };
  }

  // Check expectedArtifacts if any (verify files created in workdir)
  let artifactsOk = true;
  let missingArtifacts = [];
  if (caseDef.expectedArtifacts) {
    for (const a of caseDef.expectedArtifacts) {
      const ap = resolve(workdir, a);
      const relA = relative(resolve(workdir), ap);
      if (relA.startsWith('..')) { artifactsOk = false; missingArtifacts.push(a); continue; }
      try {
        const artifactStat = await lstat(ap);
        if (!artifactStat.isFile()) {
          artifactsOk = false;
          missingArtifacts.push(a);
        }
      } catch {
        artifactsOk = false;
        missingArtifacts.push(a);
      }
    }
  }

  if (!artifactsOk) {
    return {
      id: caseDef.id,
      ok: false,
      error: boundedRedacted(`missing artifacts: ${missingArtifacts.join(', ')}`, 2000),
      boundedOutput: boundedRedacted(execOutput, 4000),
      exitCode,
    };
  }

  return { id: caseDef.id, ok: true, boundedOutput: boundedRedacted(execOutput, 4000), exitCode };
}

function sanitizeId(id) { return id.replace(/[^A-Za-z0-9._-]/g,'_').slice(0,64); }
function utf8Prefix(s, maxBytes) {
  let used = 0;
  let out = '';
  for (const character of s) {
    const bytes = Buffer.byteLength(character, 'utf8');
    if (used + bytes > maxBytes) break;
    out += character;
    used += bytes;
  }
  return out;
}
function boundStr(s, maxBytes) {
  if (typeof s !== 'string') s = String(s);
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) return s;
  const trailer = ' …[truncated]';
  const trailerBytes = Buffer.byteLength(trailer, 'utf8');
  if (trailerBytes >= maxBytes) return utf8Prefix(s, maxBytes);
  return `${utf8Prefix(s, maxBytes - trailerBytes)}${trailer}`;
}
function boundedRedacted(value, maxBytes) {
  return boundStr(redact(String(value ?? '')), maxBytes);
}
function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
function trustedKeyCount(trustedKeys) {
  if (trustedKeys instanceof Map) return trustedKeys.size;
  return isObject(trustedKeys) ? Object.keys(trustedKeys).length : 0;
}
export function remainingCaseBudgetMs(deadlineAt, now = Date.now()) {
  const remaining = Math.ceil(deadlineAt - now);
  if (!Number.isFinite(remaining) || remaining <= 0) {
    throw new Error('case timeout budget exhausted');
  }
  return remaining;
}
function productExecutionEnv(caseRoot) {
  const env = {};
  // Keep only process-launch basics. Provider, package-registry, cloud, SSH,
  // and caller-specific credentials are intentionally not inherited by the
  // packed candidate's public entrypoint.
  for (const name of [
    'PATH', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ',
    'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT',
  ]) {
    if (typeof process.env[name] === 'string') env[name] = process.env[name];
  }
  env.HOME = caseRoot;
  env.USERPROFILE = caseRoot;
  env.TMPDIR = caseRoot;
  env.TMP = caseRoot;
  env.TEMP = caseRoot;
  env.NO_COLOR = '1';
  return env;
}
function redact(s) {
  // Redact secrets before byte bounding. Credential assignments consume the
  // rest of their line so whitespace cannot expose a suffix.
  return s.replace(/-----BEGIN ([^-]+)-----[\s\S]*?-----END \1-----/g,'[REDACTED-BLOCK]')
          .replace(/-----BEGIN [^-]+-----/g,'[REDACTED-BLOCK]')
          .replace(/[A-Za-z0-9+/]{60,}={0,2}/g,'[REDACTED-B64]')
          .replace(/\bauthorization\s*:\s*(?:bearer|basic)\s+[^\r\n]*/giu, 'authorization=[REDACTED]')
          .replace(/\b(api[_-]?key|token|secret|password)\s*[:=]\s*[^\r\n]*/giu, '$1=[REDACTED]');
}
function digestResults(results) {
  const canonical = JSON.stringify(results.map(r=>({ id:r.id, ok:r.ok })).sort((a,b) => (
    a.id < b.id ? -1 : a.id > b.id ? 1 : 0
  )));
  return createHash('sha256').update(canonical).digest('hex').slice(0,16);
}

// Guard: harness must never attempt to resolve product-internal imports.
// Provide a helper that would detect such violation if someone tries.
export function assertNoInternalImport(specifier) {
  if (typeof specifier !== 'string') throw new Error('specifier must be string');
  // internal imports often contain src/internal, lib/private, or deep paths not exported via package.json exports
  // We forbid any specifier that would require reaching inside node_modules product beyond its declared bin/exports.
  // Simple heuristic: anything containing '/src/' or '/internal' or ending with product-internal is disallowed.
  const blocked = ['/src/', '/internal/', '/private/', '/lib/internal'];
  for (const b of blocked) if (specifier.includes(b)) throw new Error(`internal import disallowed: ${specifier}`);
  return true;
}
