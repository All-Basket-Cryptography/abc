import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildRustHarness, corpusInputs, engineStats, summarizeSourceCoverage } from '../../fuzz-support.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '../../../..');
const [flag = '--native', seconds = '5', ...extra] = process.argv.slice(2);
const mode = flag.slice(2);
const budget = Number(seconds);
const seed = Number(process.env.ABC_FUZZ_SEED ?? 95);
if (extra.length || !['--native', '--source-coverage', '--asan'].includes(flag) ||
    !Number.isInteger(budget) || budget < 1 || budget > 600 ||
    !Number.isInteger(seed) || seed < 1 || seed > 0xffffffff) {
  console.error('Usage: node tools/verification/aead/fuzz/run.mjs [--native|--source-coverage|--asan] [seconds (1–600)]');
  console.error('ABC_FUZZ_SEED may be an integer from 1 to 4294967295.');
  process.exit(2);
}

const asan = flag === '--asan';
const sourceCoverage = flag === '--source-coverage';
if (asan && process.platform !== 'linux') {
  console.error('The AddressSanitizer fuzz mode requires a Linux host.');
  process.exit(2);
}
const family = 'aead-fuzz';
const artifactRoot = process.env.ABC_ARTIFACT_DIR ?? join(root, '.abc');
const output = resolve(artifactRoot, family);
mkdirSync(output, { recursive: true });
const work = mkdtempSync(join(output, 'run-'));
const logs = process.env.ABC_LOG_DIR ? resolve(process.env.ABC_LOG_DIR, family, basename(work)) : work;
const corpus = join(work, 'corpus');
const failures = join(work, 'failures');
for (const directory of [logs, corpus, failures]) mkdirSync(directory, { recursive: true });

const targetRoot = process.env.ABC_FUZZ_TARGET_DIR;
const target = targetRoot ? resolve(targetRoot, 'aead', mode) : join(work, 'target');

// Empty, partial, exact and multiple blocks independently in AAD and payload.
// Both profiles start with every mutation selector represented in the corpus.
const sizes = [
  [0, 0], [0, 1], [1, 0], [1, 1], [15, 15], [16, 0], [17, 16],
  [0, 17], [31, 32], [32, 33], [33, 31], [63, 64], [64, 65], [65, 63],
  [127, 128], [128, 129], [255, 256], [256, 255], [0, 1024], [1024, 0],
];

for (const [profile, number] of [['aes256-gcm', 0], ['chacha20-poly1305', 1]]) {
  for (const [index, [aad, plaintext]] of sizes.entries()) {
    const input = Buffer.alloc(51 + aad + plaintext);
    for (let byte = 0; byte < input.length; ++byte) input[byte] = (byte * 73 + index * 19 + number) & 255;
    input[0] = number;
    input[1] = index % 4;
    input.writeUInt16LE(aad, 2);
    writeFileSync(join(corpus, `${profile}-aad-${aad}-payload-${plaintext}`), input);
  }
}

function run(program, args, label, timeout, environment = {}) {
  const start = performance.now();
  const child = spawnSync(program, args, {
    cwd: root, encoding: 'utf8', timeout, maxBuffer: 4 * 1024 * 1024,
    env: { ...process.env, ...environment },
  });
  const log = `${child.stdout ?? ''}${child.stderr ?? ''}${child.error?.message ?? ''}`;
  const logPath = join(logs, `${label}.log`);
  writeFileSync(logPath, `${JSON.stringify([program, ...args])}\n${log}`);
  if (child.error || child.signal || child.status !== 0) {
    throw new Error(`${label} failed (${child.error?.message ?? child.signal ?? child.status}); see ${logPath}`);
  }
  return { log, elapsedMs: Math.round(performance.now() - start) };
}

const common = { seed, inputBudgetSeconds: budget, bootCorpusFiles: sizes.length * 2, path: work, logs };
let result;
try {
  const executable = buildRustHarness(run, here, target, 'aead_differential', mode);
  const inputs = corpusInputs(corpus, 'aead');
  const rawProfile = join(work, 'positive.profraw');
  const runResult = run(executable, [...inputs, `-seed=${seed}`, '-max_len=2099', '-keep_seed=1', '-timeout=10',
    '-rss_limit_mb=2048', '-print_final_stats=1', `-artifact_prefix=${failures}${sep}`,
    `-max_total_time=${budget}`], 'positive', (budget + 20) * 1000, { LLVM_PROFILE_FILE: rawProfile });

  const stats = engineStats(runResult.log);
  if (!(stats.inputs > 0) || (asan && !stats.edgeCounters)) {
    throw new Error('Expected libFuzzer execution statistics for the requested mode; see positive.log.');
  }
  const sources = ['aes256-gcm', 'chacha20-poly1305']
    .map(profile => join(root, 'src/crypto/aead', profile, 'impl/rust/src/lib.rs'));
  result = {
    ...common, status: 'passed', profiles: ['AES-256-GCM', 'ChaCha20-Poly1305'],
    sanitizer: asan ? 'address' : 'none', guidance: asan ? 'edge' : 'none',
    ...stats, elapsedMs: runResult.elapsedMs, executable, corpusDirectories: inputs,
    sourceCoverage: sourceCoverage ? summarizeSourceCoverage(run, executable, rawProfile, work, sources) : undefined,
  };
} catch (error) {
  result = { ...common, status: 'not_passed', error: error.message };
  process.exitCode = 1;
}
writeFileSync(join(work, 'result.json'), `${JSON.stringify(result, null, 2)}\n`);
console.log(JSON.stringify(result));
