#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { sha256File, verifyFixtureProvenance } from '../src/harness/provenance.mjs';
import { resolve } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const execFileAsync = promisify(execFile);

const manifestPath = process.argv[2] || 'fixtures/manifest.json';
const fixturesRoot = process.argv[3] || 'fixtures';
const tarballPath = process.env.CCE_TARBALL || process.argv[4] || null;

async function main() {
  const raw = await readFile(resolve(manifestPath), 'utf8');
  const env = JSON.parse(raw);
  const manifest = env.manifest || env;
  console.log(`checking fixture provenance for ${manifest.campaignId}…`);
  let gitRoot = null;
  try { const { stdout } = await execFileAsync('git', ['rev-parse','--show-toplevel']); gitRoot = stdout.trim(); } catch {}
  await verifyFixtureProvenance(manifest.fixtures, { fixturesRoot: resolve(fixturesRoot), gitRoot });
  console.log(`fixtures ok: ${manifest.fixtures.length} entries`);
  if (manifest.product?.tarballSha256 && tarballPath) {
    const actual = await sha256File(resolve(tarballPath));
    if (actual !== manifest.product.tarballSha256) {
      console.error(`product sha mismatch: expected ${manifest.product.tarballSha256} got ${actual}`);
      process.exit(1);
    }
    console.log(`product ok: ${actual}`);
  } else if (manifest.product?.tarballSha256) {
    console.log(`product sha declared: ${manifest.product.tarballSha256} (set CCE_TARBALL to verify)`);
  }
  console.log('provenance ok');
}
main().catch(e=>{ console.error(e.message); if(e.errors) console.error(e.errors); process.exit(1); });
