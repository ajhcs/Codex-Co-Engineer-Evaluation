#!/usr/bin/env node
/**
 * Regenerate fleet golden receipts deterministically (E03).
 *
 * For every declared scenario (sorted by filename) the runner executes the
 * scenario twice and refuses to write anything unless both runs are
 * byte-identical — two-run evidence is a generation precondition, not a
 * post-hoc check. Goldens are canonical JSON receipts keyed by scenario id.
 */
import { createHash } from 'node:crypto';
import { readdir, readFile, writeFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { runScenario } from '../src/fleet/scenario.mjs';

const scenariosDir = process.argv[2] || 'fixtures/scenarios';
const goldensDir = process.argv[3] || 'fixtures/goldens';

const files = (await readdir(scenariosDir)).filter((f) => f.endsWith('.json')).sort();
if (files.length === 0) {
  console.error(`no scenarios found in ${scenariosDir}`);
  process.exit(1);
}
await mkdir(goldensDir, { recursive: true });

const index = [];
for (const file of files) {
  const scenario = JSON.parse(await readFile(join(scenariosDir, file), 'utf8'));
  const first = Buffer.from(JSON.stringify(runScenario(scenario)), 'utf8');
  const second = Buffer.from(JSON.stringify(runScenario(scenario)), 'utf8');
  if (!first.equals(second)) {
    console.error(`${scenario.scenarioId}: two-run determinism failure`);
    process.exit(1);
  }
  if (first.length > 65536) {
    console.error(`${scenario.scenarioId}: receipt exceeds 64 KiB bound (${first.length})`);
    process.exit(1);
  }
  const receiptName = `${scenario.scenarioId}.receipt.json`;
  await writeFile(join(goldensDir, receiptName), first);
  index.push({
    scenario: file,
    scenarioId: scenario.scenarioId,
    receipt: `goldens/${receiptName}`,
    receiptSha256: createHash('sha256').update(first).digest('hex'),
    receiptBytes: first.length,
  });
  console.log(`${scenario.scenarioId}: ${first.length} bytes, digest ${index[index.length - 1].receiptSha256.slice(0, 16)}…`);
}
await writeFile(
  join(goldensDir, 'index.json'),
  `${JSON.stringify(index, null, 2)}\n`,
);
console.log(`ok: ${index.length} golden receipts regenerated with byte-identical two-run evidence`);
