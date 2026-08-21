/**
 * Deterministic npm pack filename resolution via `npm pack --json`.
 * Avoids fragile stdout filename scraping from `npm pack --silent`.
 */

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const SAFE_TARBALL_BASENAME = /^[A-Za-z0-9~][A-Za-z0-9._~+-]{0,247}\.tgz$/u;

/**
 * Parse `npm pack --json` stdout and return the single packed filename.
 * @param {string} stdout
 * @returns {string}
 */
export function parseNpmPackJson(stdout) {
  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch (e) {
    throw new Error(`npm pack --json: invalid JSON (${e.message})`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error('npm pack --json: expected array result');
  }
  if (parsed.length === 0) {
    throw new Error('npm pack --json: absent filename (empty result)');
  }
  if (parsed.length !== 1) {
    throw new Error(`npm pack --json: ambiguous filename (${parsed.length} entries)`);
  }
  const filename = parsed[0]?.filename;
  if (typeof filename !== 'string' || filename.length === 0) {
    throw new Error('npm pack --json: absent filename');
  }
  // npm pack returns one archive basename. Reject traversal, special directory
  // names, non-tarball results, and characters that cannot occur in a normal
  // npm pack filename.
  if (!SAFE_TARBALL_BASENAME.test(filename)) {
    throw new Error(`npm pack --json: unsafe filename ${filename}`);
  }
  return filename;
}

/**
 * Run `npm pack --json` in cwd and return absolute path to the packed tarball.
 * @param {string} cwd
 * @param {{ env?: NodeJS.ProcessEnv }} [options]
 */
export async function npmPackToFile(cwd, options = {}) {
  const env = options.env || process.env;
  const { stdout } = await execFileAsync('npm', ['pack', '--json'], {
    cwd,
    env,
    maxBuffer: 2 * 1024 * 1024,
  });
  const filename = parseNpmPackJson(stdout);
  return { filename, tarballPath: `${cwd.replace(/\/+$/, '')}/${filename}` };
}
