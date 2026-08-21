#!/usr/bin/env node
import { mkdtemp, writeFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { sha256File } from '../src/harness/provenance.mjs';
const execFileAsync = promisify(execFile);

const td = await mkdtemp(join(tmpdir(), 'mock-product-'));
await writeFile(join(td,'package.json'), JSON.stringify({ name: "codex-co-engineer", version: "3.3.0", bin: { "codex-co-engineer": "./bin/cli.js"}}, null, 2));
await mkdir(join(td,'bin'), {recursive: true});
await writeFile(join(td,'bin/cli.js'), '#!/usr/bin/env node\nconsole.log("codex-co-engineer mock v3.3.0 --help");\n', {mode:0o755});
const { stdout } = await execFileAsync('npm', ['pack', '--silent'], { cwd: td });
const tgz = join(td, stdout.trim().split('\n').pop());
const sha = await sha256File(tgz);
console.log(tgz);
console.log(sha);
if (process.argv[2]) {
  const { copyFile } = await import('node:fs/promises');
  await copyFile(tgz, process.argv[2]);
  console.log(`copied to ${process.argv[2]}`);
}
