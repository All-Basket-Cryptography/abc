import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, delimiter, dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildRustHarness, corpusInputs, engineStats, summarizeSourceCoverage } from '../../fuzz-support.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '../../../..');
const providerDirectory = join(root, 'src/internal/providers/interop/rust/src');
const providerSources = ['lib.rs', 'otp.rs'].map(file => join(providerDirectory, file));
const harnessSource = join(here, 'fuzz_targets/differential.rs');
const args = process.argv.slice(2);
const modes = ['native', 'source-coverage', 'asan'];
const mode = args[0]?.startsWith('--') && modes.includes(args[0].slice(2))
  ? args.shift().slice(2) : 'native';
const replay = args.length === 2 && args[0] === '--replay' ? resolve(args[1]) : null;
const budget = replay ? null : Number(args[0] ?? 5);
const seed = Number(process.env.ABC_FUZZ_SEED ?? 95);
if ((!replay && (args.length > 1 || !Number.isInteger(budget) || budget < 1 || budget > 600))
    || !Number.isInteger(seed) || seed < 1 || seed > 0xffffffff) {
  console.error('Usage: node tools/verification/interop/fuzz/run.mjs [--native|--source-coverage|--asan] [seconds (1–600) | --replay case-file]');
  console.error('ABC_FUZZ_SEED may be an integer from 1 to 4294967295.');
  process.exit(2);
}
if (mode === 'asan' && process.platform !== 'linux') {
  console.error('The AddressSanitizer fuzz mode requires a Linux host.');
  process.exit(2);
}

const family = 'interop';
const output = resolve(process.env.ABC_ARTIFACT_DIR ?? join(root, '.abc'), `${family}-fuzz`);
mkdirSync(output, { recursive: true });
const work = mkdtempSync(join(output, 'run-'));
const logs = process.env.ABC_LOG_DIR
  ? resolve(process.env.ABC_LOG_DIR, `${family}-fuzz`, basename(work)) : work;
const oracleDir = join(work, 'oracle');
const failures = join(work, 'failures');
for (const directory of [logs, oracleDir, failures]) mkdirSync(directory, { recursive: true });
const target = process.env.ABC_FUZZ_TARGET_DIR
  ? resolve(process.env.ABC_FUZZ_TARGET_DIR, family, mode) : join(work, 'target');
const windows = process.platform === 'win32';
const rawProfile = join(work, 'runtime.profraw');
const python = process.env.ABC_PYTHON ?? (windows ? 'python' : 'python3');
const environment = {
  ...process.env,
  PATH: [oracleDir, process.env.PATH].join(delimiter),
  ABC_INTEROP_ORACLE: join(oracleDir, windows ? 'checks.dll' : 'checks.so'),
  ...(mode === 'source-coverage' ? { LLVM_PROFILE_FILE: rawProfile } : {}),
};

function run(program, args, label, timeout) {
  const start = performance.now();
  const child = spawnSync(program, args, {
    cwd: root, env: environment, encoding: 'utf8', timeout, maxBuffer: 4 * 1024 * 1024,
  });
  const log = `${child.stdout ?? ''}${child.stderr ?? ''}${child.error?.message ?? ''}`;
  const logPath = join(logs, `${label}.log`);
  writeFileSync(logPath, `${JSON.stringify([program, ...args])}\n${log}`);
  if (child.error || child.signal || child.status !== 0) {
    throw new Error(`${label} failed (${child.error?.message ?? child.signal ?? child.status}); see ${logPath}`);
  }
  return { log, stdout: child.stdout, elapsedMs: Math.round(performance.now() - start) };
}

function seedCorpus() {
  const directory = join(work, 'corpus');
  mkdirSync(directory);
  const fixture = readFileSync(join(root, 'src/internal/providers/interop/vectors.txt'), 'ascii');
  const profiles = new Set();
  let files = 0;
  function write(id, mutation, key, input, context, factor, size) {
    const header = Buffer.alloc(16);
    header[0] = id - 1;
    header[1] = mutation;
    header.writeUInt16LE(key.length, 2);
    header.writeUInt16LE(input.length, 4);
    header.writeUInt16LE(size, 6);
    header.writeBigUInt64LE(factor, 8);
    writeFileSync(join(directory, `profile-${String(id).padStart(2, '0')}-${files++}`),
      Buffer.concat([header, key, input, context]));
  }
  for (const line of fixture.split(/\r?\n/)) {
    if (!line || line.startsWith('#')) continue;
    const [idText, keyHex, inputHex, contextHex, factorText, sizeText] = line.split('|');
    const id = Number(idText);
    const [key, input, context] = [keyHex, inputHex, contextHex].map(hex => Buffer.from(hex, 'hex'));
    const factor = BigInt(factorText || 0);
    const size = Number(sizeText || 0);
    if (key.length > 256 || input.length > 2048 || context.length > 2048) continue;
    if (id === 17 && (factor > 64n || size > 128)) continue;
    const atHkdfLimit = id >= 18 && size === 255 * (id === 19 ? 64 : 32);
    write(id, atHkdfLimit ? 1 : 0, key, input, context, factor, size);
    profiles.add(id);
  }
  if (profiles.size !== 20) throw new Error('Expected vector seeds for all 20 interop profiles.');

  const empty = Buffer.alloc(0);
  const key = Buffer.alloc(20, 0x53);
  for (let id = 13; id <= 16; id++) {
    for (const mutation of [1, 2, 3]) write(id, mutation, key, empty, empty, 59n, 8);
    if (id > 13) write(id, 4, key, empty, empty, 0xffffffffffffffffn, 8);
  }
  for (const mutation of [1, 2, 3]) write(17, mutation, key, key, empty, 1n, 20);
  write(17, 0, key, key, empty, 1n, 0);
  write(17, 4, key, key, empty, 7n, 41);
  for (let id = 18; id <= 20; id++) {
    for (const mutation of [2, 3]) write(id, mutation, key, empty, key, 0n, 0);
    write(id, 4, key, empty, key, 0n, 129);
  }
  return { directory, files };
}

const common = {
  seed, inputBudgetSeconds: budget, replay, path: work, logs,
  platform: process.platform, architecture: process.arch, buildMode: mode,
  sanitizer: mode === 'asan' ? 'address' : 'none',
  guidance: mode === 'asan' ? 'edge' : 'none',
};
let result;
try {
  if (replay && !statSync(replay).isFile()) throw new Error('Replay requires a regular case file.');
  const boot = replay ? null : seedCorpus();
  const oracle = run(python, ['-B', join(here, 'prepare_oracle.py'), oracleDir], 'oracle', 300_000);
  const executable = buildRustHarness(run, here, target, 'interop_differential', mode);
  const campaign = replay ? [replay, '-runs=1'] : [
    ...corpusInputs(boot.directory, family), `-max_total_time=${budget}`, '-max_len=4368', '-keep_seed=1',
  ];
  const executed = run(executable, [...campaign, `-seed=${seed}`, '-timeout=10', '-rss_limit_mb=2048',
    '-print_final_stats=1', `-artifact_prefix=${failures}${sep}`],
  'positive', ((budget ?? 1) + 20) * 1000);
  const stats = engineStats(executed.log);
  if ((!replay && !(stats.inputs > 0)) || (mode === 'asan' && !stats.edgeCounters)) {
    throw new Error('Expected libFuzzer execution statistics for the requested mode; see positive.log.');
  }
  const coverage = mode === 'source-coverage'
    ? summarizeSourceCoverage(run, executable, rawProfile, work, [...providerSources, harnessSource])
    : undefined;
  result = {
    ...common, ...stats, status: 'passed', executable, profiles: 20,
    oracle: oracle.stdout.trim(), oracleSanitizer: 'undefined-trap',
    bootCorpusFiles: boot?.files ?? 0, elapsedMs: executed.elapsedMs, sourceCoverage: coverage,
  };
} catch (error) {
  result = { ...common, status: 'not_passed', error: error.message };
  process.exitCode = 1;
}
writeFileSync(join(work, 'result.json'), `${JSON.stringify(result, null, 2)}\n`);
console.log(JSON.stringify(result));
