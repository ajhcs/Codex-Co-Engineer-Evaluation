#!/usr/bin/env node
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { sha256Bytes } from '../src/harness/provenance.mjs';

const destination = process.argv[2] ? resolve(process.argv[2]) : null;
if (!destination) throw new Error('usage: make-mock-product.mjs <destination.tgz>');

const packageJson = Buffer.from(JSON.stringify({
  name: 'codex-co-engineer',
  version: '3.3.0',
  bin: { 'codex-co-engineer': './bin/cli.js' },
}, null, 2));
const cli = Buffer.from('#!/usr/bin/env node\nconsole.log("codex-co-engineer mock v3.3.0 --help");\n');

const tarball = gzipStored(makeTar([
  { name: 'package/package.json', mode: 0o644, bytes: packageJson },
  { name: 'package/bin/cli.js', mode: 0o755, bytes: cli },
]));
await writeFile(destination, tarball, { mode: 0o644 });
console.log(destination);
console.log(sha256Bytes(tarball));
console.log(`copied to ${destination}`);

function makeTar(entries) {
  const chunks = [];
  for (const entry of entries) {
    const header = Buffer.alloc(512);
    writeAscii(header, entry.name, 0, 100);
    writeAscii(header, octal(entry.mode, 8), 100, 8);
    writeAscii(header, octal(0, 8), 108, 8);
    writeAscii(header, octal(0, 8), 116, 8);
    writeAscii(header, octal(entry.bytes.length, 12), 124, 12);
    writeAscii(header, octal(0, 12), 136, 12);
    header.fill(0x20, 148, 156);
    header[156] = '0'.charCodeAt(0);
    writeAscii(header, 'ustar\0', 257, 6);
    writeAscii(header, '00', 263, 2);
    const checksum = header.reduce((sum, byte) => sum + byte, 0);
    writeAscii(header, `${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8);
    chunks.push(header, entry.bytes);
    const remainder = entry.bytes.length % 512;
    if (remainder !== 0) chunks.push(Buffer.alloc(512 - remainder));
  }
  chunks.push(Buffer.alloc(1024));
  return Buffer.concat(chunks);
}

function writeAscii(buffer, value, offset, length) {
  const bytes = Buffer.from(value, 'ascii');
  if (bytes.length > length) throw new Error(`tar field exceeds ${length} bytes: ${value}`);
  bytes.copy(buffer, offset);
}

function octal(value, width) {
  const digits = value.toString(8);
  if (digits.length >= width) throw new Error(`tar value exceeds ${width} bytes: ${value}`);
  return `${digits.padStart(width - 1, '0')}\0`;
}

// Canonical gzip with DEFLATE stored blocks. Avoiding compressor-version
// choices makes the exact artifact SHA stable across Node/npm releases.
function gzipStored(bytes) {
  const chunks = [Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff])];
  for (let offset = 0; offset < bytes.length;) {
    const length = Math.min(65_535, bytes.length - offset);
    const final = offset + length === bytes.length;
    const header = Buffer.alloc(5);
    header[0] = final ? 0x01 : 0x00;
    header.writeUInt16LE(length, 1);
    header.writeUInt16LE((~length) & 0xffff, 3);
    chunks.push(header, bytes.subarray(offset, offset + length));
    offset += length;
  }
  const trailer = Buffer.alloc(8);
  trailer.writeUInt32LE(crc32(bytes), 0);
  trailer.writeUInt32LE(bytes.length >>> 0, 4);
  chunks.push(trailer);
  return Buffer.concat(chunks);
}

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}
