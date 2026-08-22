#!/usr/bin/env node
import { cmdValidate, cmdCanonicalize, cmdKeygen, cmdSign, cmdVerify, cmdRun, cmdSeedBuild, cmdSeedVerify } from '../src/cli/commands.mjs';

const args = process.argv.slice(2);
const help = `
cce-eval — independent black-box harness for Codex-Co-Engineer R1 (v3.3.0)

Usage:
  cce-eval validate <manifest.json>
  cce-eval canonicalize <manifest.json> [out.json]
  cce-eval keygen --private <priv.pem> --public <pub.pem>
  cce-eval sign <manifest.json> --private <priv.pem> [--out <envelope.json>]
  cce-eval verify <envelope.json> --public <pub.pem>
  cce-eval run <envelope.json> --tarball <product.tgz> --fixtures <dir> [--public <pub.pem>] [--work-root <dir>]
  cce-eval seed-build <dest-dir> --seed <seed> [--fault <id>] [--fault <id2>] [--json <oracle-out.json>] [--sink <bare-dir>]
  cce-eval seed-verify <repo-dir> --oracle <record.json> [--remote <bare-sink>] [--probe-ref <src:dst>] [--force]

Trust boundary:
  - Harness installs the packed tarball offline and executes its contained public bin with node.
  - No import of product internals. Manifest canonicalization + Ed25519 signatures enforce integrity.
  - Fixture provenance verified via sha256 + git commit (immutable).
  - No secrets committed; owner supplies Ed25519 PEM keys.

Outputs are bounded & redact-safe. Use --help for details.
`.trim();

function parseFlags(argv) {
  const flags = {};
  const pos = [];
  for (let i=0;i<argv.length;i++) {
    const a=argv[i];
    if (a.startsWith('--')) {
      const k=a.slice(2);
      const v=argv[i+1] && !argv[i+1].startsWith('--') ? argv[++i] : true;
      flags[k]=v;
    } else pos.push(a);
  }
  return { flags, pos };
}

async function main() {
  if (!args.length || args[0]==='--help' || args[0]==='-h') { console.log(help); return; }
  const cmd = args[0];
  const rest = args.slice(1);
  const { flags, pos } = parseFlags(rest);
  try {
    switch (cmd) {
      case 'validate': {
        if (!pos[0]) throw new Error('manifest path required');
        await cmdValidate(pos[0]); break;
      }
      case 'canonicalize': {
        if (!pos[0]) throw new Error('manifest path required');
        await cmdCanonicalize(pos[0], pos[1] || flags.out); break;
      }
      case 'keygen': {
        const privatePath = flags.private || flags.outPrivate;
        const publicPath = flags.public || flags.outPublic;
        if (!privatePath || !publicPath) throw new Error('keygen requires --private <priv.pem> and --public <pub.pem>');
        await cmdKeygen(privatePath, publicPath); break;
      }
      case 'sign': {
        if (!pos[0]) throw new Error('manifest path required');
        const priv = flags.private || flags.key || pos[1];
        if (!priv) throw new Error('--private <priv.pem> required');
        await cmdSign(pos[0], priv, flags.out || pos[2]); break;
      }
      case 'verify': {
        if (!pos[0]) throw new Error('envelope path required');
        const pub = flags.public || flags.key || pos[1];
        if (!pub) throw new Error('--public <pub.pem> required');
        await cmdVerify(pos[0], pub); break;
      }
      case 'run': {
        if (!pos[0]) throw new Error('envelope/manifest path required');
        const tarball = flags.tarball || flags.product;
        const fixtures = flags.fixtures || flags.fixturesRoot;
        if (!tarball) throw new Error('--tarball <product.tgz> required');
        if (!fixtures) throw new Error('--fixtures <dir> required');
        const opts = { tarballPath: tarball, fixturesRoot: fixtures, workRoot: flags['work-root'] };
        if (flags.public) {
          const { readFile } = await import('node:fs/promises');
          const { fingerprint } = await import('../src/manifest/signing.mjs');
          const pubPem = await readFile(flags.public, 'utf8');
          const keyId = fingerprint(pubPem);
          opts.trustedKeys = { [keyId]: pubPem };
        }
        await cmdRun(pos[0], opts);
        break;
      }
      case 'seed-build': {
        if (!pos[0]) throw new Error('destination directory required');
        if (!flags.seed) throw new Error('--seed <seed> required');
        const faults = [].concat(flags.fault || flags.faults || []);
        await cmdSeedBuild(pos[0], {
          seed: String(flags.seed),
          faults,
          jsonOut: flags.json || null,
          sinkDir: flags.sink || null,
        });
        break;
      }
      case 'seed-verify': {
        if (!pos[0]) throw new Error('repository directory required');
        await cmdSeedVerify(pos[0], {
          oraclePath: flags.oracle || flags.json || null,
          remote: flags.remote || null,
          probeRef: flags['probe-ref'] || null,
          force: Boolean(flags.force),
        });
        break;
      }
      default: console.error(`unknown command: ${cmd}\n${help}`); process.exitCode=1;
    }
  } catch (e) {
    console.error(`error: ${e.message}`);
    if (e.errors) for (const er of e.errors) console.error(` - ${er}`);
    process.exitCode=1;
  }
}
main();
