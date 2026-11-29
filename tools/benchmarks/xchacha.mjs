import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import os from 'node:os';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

import * as javascript from '../../src/internal/providers/xchacha/javascript/core.mjs';
import * as typescript from '../../src/internal/providers/xchacha/typescript/core.mts';

const root = new URL('../../', import.meta.url);
const source = 'src/internal/providers/xchacha';
const path = (relative) => fileURLToPath(new URL(relative, root));
const fixture = `${source}/vectors.txt`;
const checker = `${source}/check-ecmascript.mjs`;
const engines = { javascript, typescript };
const samples = 9;
let checksum = 0;
const results = [];

for (const name of Object.keys(engines)) {
  const replay = spawnSync(process.execPath, [path(checker), name, path(fixture)], { encoding: 'utf8' });
  assert.equal(replay.status, 0, replay.stderr || replay.error?.message);
}

function measure(action, batchSize) {
  const started = performance.now();
  for (let index = 0; index < batchSize; index++) checksum ^= action()[index % 32];
  return (performance.now() - started) * 1000 / batchSize;
}

// Repeat fixed, public synthetic inputs to measure the API with stable fixtures.
const key = Buffer.alloc(32, 0x61);
const streamKey = Buffer.alloc(32, 0x65);
const nonce = Buffer.alloc(24, 0x62);
const aad = Buffer.alloc(24, 0x63);
for (const size of [64, 1024, 65536, 1048576]) {
  const input = Buffer.alloc(size, 0x64);
  const encrypted = javascript.xor(streamKey, nonce, 1, input);
  const packet = javascript.seal(key, nonce, aad, input);
  const operations = {
    xor: [(engine) => engine.xor(streamKey, nonce, 1, input), encrypted],
    seal: [(engine) => engine.seal(key, nonce, aad, input), packet],
    open: [(engine) => engine.open(key, nonce, aad, packet), input],
  };
  const batchSize = Math.min(1024, Math.max(64, (8 * 1024 * 1024) / size));
  for (const [operation, [run, expected]] of Object.entries(operations)) {
    const phases = Object.entries(engines).map(([name, engine]) => ({ name, engine, values: [] }));
    for (const { engine } of phases) {
      assert.deepEqual(run(engine), expected);
      measure(() => run(engine), batchSize);
    }
    for (let index = 0; index < samples; index++) {
      const ordered = index % 2 ? [...phases].reverse() : phases;
      for (const { engine, values } of ordered) values.push(measure(() => run(engine), batchSize));
    }
    const timings = Object.fromEntries(phases.map(({ name, values }) => {
      const median = [...values].sort((a, b) => a - b)[Math.floor(samples / 2)];
      return [name, { medianMicros: median, medianMiBps: size * 1_000_000 / (1024 ** 2 * median), samplesMicros: values }];
    }));
    results.push({ operation, payloadBytes: size, aadBytes: operation === 'xor' ? 0 : aad.length, batchSize, timings });
  }
}

const tracked = [fixture, checker, `${source}/javascript/core.mjs`, `${source}/typescript/core.mts`,
  'src/internal/inputs/bytes.mjs', 'src/internal/inputs/bytes.mts', 'tools/benchmarks/xchacha.mjs'];
const sourceDigests = Object.fromEntries(tracked.map((name) => [name,
  createHash('sha256').update(readFileSync(path(name))).digest('hex')]));
console.log(JSON.stringify({
  host: { platform: process.platform, arch: process.arch, cpu: os.cpus()[0].model,
    node: process.version, openssl: process.versions.openssl },
  method: { samples, warmupBatches: 1, batchOrder: 'alternating', fixture: 'public fixed inputs', checksum },
  sourceDigests,
  results,
}, null, 2));
