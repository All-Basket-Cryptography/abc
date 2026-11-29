import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const entries = { javascript: 'index.mjs', typescript: 'index.mts' };
const prefixes = [
  'cshake', 'kmac', 'kmacxof', 'tuplehash', 'tuplehashxof',
  'parallelhash', 'parallelhashxof', 'turboshake', 'kt',
];
const profiles = [...prefixes.flatMap(prefix => [`${prefix}128`, `${prefix}256`]), 'ascon-hash256', 'ascon-xof128'];
const [language, fixture, mode] = process.argv.slice(2);
if (!Object.hasOwn(entries, language) || !fixture || (mode && mode !== '--bench')) {
  throw new Error('Usage: check-ecmascript.mjs <javascript|typescript> <vectors> [--bench]');
}

async function load(profile) {
  const isMac = profile.startsWith('kmac');
  const entry = `../../../crypto/${isMac ? 'mac' : 'hash'}/${profile}/impl/${language}/${entries[language]}`;
  const api = await import(new URL(entry, import.meta.url));
  return isMac ? api.authenticate : api.digest;
}

function prepare(profile, inputs) {
  const { message, name, custom, key, items, blockSize, domain, length } = inputs;
  if (profile.startsWith('cshake')) return [message, name, custom, length];
  if (profile.startsWith('kmac')) return [key, message, custom, length];
  if (profile.startsWith('tuplehash')) return [items, custom, length];
  if (profile.startsWith('parallelhash')) return [message, blockSize, custom, length];
  if (profile.startsWith('turboshake')) return [message, domain, length];
  if (profile.startsWith('kt')) return [message, custom, length];
  if (profile === 'ascon-hash256') return [message];
  return [message, length];
}

function hex(text) {
  return Buffer.from(text, 'hex');
}

const apis = new Map(await Promise.all(profiles.map(async profile => [profile, await load(profile)])));

if (mode === '--bench') {
  const sizes = [[64, 256], [4096, 48], [65536, 8]];
  const custom = new TextEncoder().encode('ABC benchmark');
  const key = new Uint8Array(32).fill(0xa5);
  const name = new Uint8Array(0);
  console.log('profile,size,repetitions,elapsed_ns');
  for (const [profile, run] of apis) {
    for (const [size, repetitions] of sizes) {
      const message = Uint8Array.from({ length: size }, (_, index) => index % 251);
      const argumentsForProfile = prepare(profile, {
        message, custom, key, name, items: [message], blockSize: 8192, domain: 0x1f, length: 32,
      });
      for (let i = 0; i < 4; i += 1) run(...argumentsForProfile);
      let output;
      const start = process.hrtime.bigint();
      for (let i = 0; i < repetitions; i += 1) output = run(...argumentsForProfile);
      const elapsed = process.hrtime.bigint() - start;
      assert.equal(output.length, 32);
      console.log(`${profile},${size},${repetitions},${elapsed}`);
    }
  }
} else {
  const text = await readFile(fixture, 'ascii');
  const seen = new Set();
  let count = 0;
  let rejected = 0;
  for (const line of text.split(/\r?\n/)) {
    if (!line || line.startsWith('#')) continue;
    const [profile, message, name, custom, key, tuple, blockSize, domain, length, expected] = line.split('|');
    const run = apis.get(profile);
    assert(run, `Unknown sponge profile ${profile}`);
    const inputs = prepare(profile, {
      message: hex(message), name: hex(name), custom: hex(custom), key: hex(key),
      items: tuple === '-' ? [] : tuple.split(',').map(hex),
      blockSize: Number(blockSize), domain: Number(domain), length: Number(length),
    });
    if (expected === '!') {
      assert.throws(() => run(...inputs), RangeError, `${profile} row ${count + 1}`);
      rejected += 1;
    } else {
      assert.equal(Buffer.from(run(...inputs)).toString('hex'), expected, `${profile} row ${count + 1}`);
      seen.add(profile);
    }
    count += 1;
  }
  assert.equal(seen.size, profiles.length, 'Expected successful vectors for every profile');
  console.log(`passed ${count - rejected} vectors and ${rejected} rejection cases across ${seen.size} profiles; Node ${process.version}`);
}
