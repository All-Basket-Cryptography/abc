import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import os from 'node:os';
import { performance } from 'node:perf_hooks';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import * as javascript from '../../src/internal/providers/aes-aead/javascript/core.mjs';
import * as typescript from '../../src/internal/providers/aes-aead/typescript/core.mts';

const root = new URL('../../', import.meta.url);
const source = new URL('src/internal/providers/aes-aead/', root);
const fixture = fileURLToPath(new URL('vectors.txt', source));
const checker = fileURLToPath(new URL('check-ecmascript.mjs', source));

for (const language of ['javascript', 'typescript']) {
  const preflight = spawnSync(process.execPath, [checker, language, fixture], { encoding: 'utf8' });
  assert.equal(preflight.status, 0, preflight.stderr || preflight.error?.message);
}

const profiles = { 'aes192-gcm': 24, 'aes128-ccm': 16, 'aes192-ccm': 24, 'aes256-ccm': 32 };
const languages = { javascript, typescript };
const samples = 9;
const batchSize = 256;
const results = [];
let checksum = 0;

function digest(file) {
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

function measure(action) {
  const start = performance.now();
  for (let i = 0; i < batchSize; ++i) checksum ^= action()[i % 32];
  return (performance.now() - start) * 1000 / batchSize;
}

for (const [profile, width] of Object.entries(profiles)) {
  const key = Buffer.alloc(width, 0x75);
  const nonce = Buffer.alloc(12, 0x21);
  const aad = Buffer.alloc(24, 0x3e);
  for (const length of [64, 1024, 16384]) {
    const plaintext = Buffer.alloc(length, 0x92);
    const packet = javascript.seal(profile, key, nonce, aad, plaintext);
    for (const engine of Object.values(languages)) {
      assert.deepEqual(Buffer.from(engine.seal(profile, key, nonce, aad, plaintext)), packet);
      assert.deepEqual(Buffer.from(engine.open(profile, key, nonce, aad, packet)), plaintext);
    }
    for (const operation of ['seal', 'open']) {
      const message = operation === 'seal' ? plaintext : packet;
      const phases = Object.fromEntries(Object.entries(languages).map(([name, engine]) => [
        name, { run: () => engine[operation](profile, key, nonce, aad, message), samplesMicros: [] },
      ]));
      const names = Object.keys(phases);
      for (const entry of Object.values(phases)) measure(entry.run);
      for (let index = 0; index < samples; ++index) {
        for (const name of index % 2 ? [...names].reverse() : names) {
          const phase = phases[name];
          phase.samplesMicros.push(measure(phase.run));
        }
      }
      const timings = Object.fromEntries(Object.entries(phases).map(([name, { samplesMicros }]) => [
        name, { medianMicros: [...samplesMicros].sort((a, b) => a - b)[Math.floor(samples / 2)], samplesMicros },
      ]));
      results.push({ profile, operation, payloadBytes: length, aadBytes: aad.length, inputBytes: message.length, timings });
    }
  }
}

const inputs = [
  'src/internal/providers/aes-aead/vectors.txt',
  'src/internal/providers/aes-aead/check-ecmascript.mjs',
  'src/internal/providers/aes-aead/javascript/core.mjs',
  'src/internal/providers/aes-aead/typescript/core.mts',
  'src/internal/inputs/bytes.mjs', 'src/internal/inputs/bytes.mts', 'tools/benchmarks/aes-aead.mjs',
];
console.log(JSON.stringify({
  host: { platform: process.platform, arch: process.arch, cpu: os.cpus()[0].model,
    release: os.release(), node: process.version, openssl: process.versions.openssl },
  method: { samples, batchSize, nonce: 'fixed synthetic test fixture', checksum, model: 'public inputs, alternating order' },
  sourceDigests: Object.fromEntries(inputs.map(path => [path, digest(new URL(path, root))])),
  results,
}, null, 2));
