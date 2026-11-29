import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, delimiter, dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildRustHarness, corpusInputs, engineStats, summarizeSourceCoverage } from '../../fuzz-support.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '../../../..');
const provider = join(root, 'src/internal/providers/signature-verification');
const family = 'signature-verification';
const windows = process.platform === 'win32';
const modes = ['native', 'source-coverage', 'asan'];
const args = process.argv.slice(2);
const mode = args[0]?.startsWith('--') && modes.includes(args[0].slice(2)) ? args.shift().slice(2) : 'native';
const replay = args.length === 2 && args[0] === '--replay' ? resolve(args[1]) : null;
const budget = replay ? null : Number(args[0] ?? 5);
const seed = Number(process.env.ABC_FUZZ_SEED ?? 197);
if ((!replay && (args.length > 1 || !Number.isInteger(budget) || budget < 1 || budget > 600))
    || !Number.isInteger(seed) || seed < 1 || seed > 0xffffffff) {
  console.error('Usage: node tools/verification/signature-verification/fuzz/run.mjs [--native|--source-coverage|--asan] [seconds (1–600) | --replay case-file]');
  console.error('ABC_FUZZ_SEED may be an integer from 1 to 4294967295.');
  process.exit(2);
}
if (mode === 'asan' && process.platform !== 'linux') {
  console.error('The AddressSanitizer fuzz mode requires a Linux host.');
  process.exit(2);
}

const output = resolve(process.env.ABC_ARTIFACT_DIR ?? join(root, '.abc'), `${family}-fuzz`);
mkdirSync(output, { recursive: true });
const work = mkdtempSync(join(output, 'run-'));
const logs = process.env.ABC_LOG_DIR ? resolve(process.env.ABC_LOG_DIR, `${family}-fuzz`, basename(work)) : work;
const oracleDir = join(work, 'oracle');
const failures = join(work, 'failures');
for (const directory of [logs, oracleDir, failures]) mkdirSync(directory, { recursive: true });
const target = process.env.ABC_FUZZ_TARGET_DIR
  ? resolve(process.env.ABC_FUZZ_TARGET_DIR, family, mode) : join(work, 'target');
const rawProfile = join(work, 'runtime.profraw');
const python = process.env.ABC_PYTHON ?? (windows ? 'python' : 'python3');
const opensslDir = windows ? dirname(process.env.ABC_OPENSSL_LIBRARY
  ?? 'C:/Program Files/Git/mingw64/bin/libcrypto-3-x64.dll') : null;
const environment = {
  ...process.env,
  PATH: [oracleDir, opensslDir, process.env.PATH].filter(Boolean).join(delimiter),
  ABC_SIGNATURE_VERIFICATION_ORACLE: join(oracleDir, windows ? 'checks.dll' : 'checks.so'),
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
  const fixture = readFileSync(join(provider, 'vectors.txt'), 'ascii');
  const validSamples = new Map();
  let files = 0;

  function write(profile, mode, key, signature, message) {
    const header = Buffer.alloc(6);
    header[0] = profile - 1;
    header[1] = mode;
    header.writeUInt16LE(key.length, 2);
    header.writeUInt16LE(signature.length, 4);
    writeFileSync(join(directory, `profile-${String(profile).padStart(2, '0')}-${files++}`),
      Buffer.concat([header, key, signature, message]));
  }

  for (const line of fixture.split(/\r?\n/)) {
    if (!line || line.startsWith('#')) continue;
    const [id, keyHex, messageHex, signatureHex, expected] = line.split('|');
    const profile = Number(id);
    const [key, signature, message] = [keyHex, signatureHex, messageHex].map(hex => Buffer.from(hex, 'hex'));
    if (key.length > 513 || signature.length > 513 || message.length > 4096) continue;
    write(profile, 0, key, signature, message);
    if (expected === '1' && !validSamples.has(profile)) {
      validSamples.set(profile, [key, signature, message]);
    }
  }
  if (validSamples.size !== 20) throw new Error('Expected a valid signature seed for every profile.');
  for (const [profile, parts] of validSamples) {
    for (let mode = 1; mode <= 6; mode++) write(profile, mode, ...parts);
  }
  return { directory, files };
}

const common = {
  seed, inputBudgetSeconds: budget, replay, path: work, logs,
  platform: process.platform, architecture: process.arch, buildMode: mode,
  sanitizer: mode === 'asan' ? 'address' : 'none', guidance: mode === 'asan' ? 'edge' : 'none',
};
let result;
try {
  if (replay && !statSync(replay).isFile()) throw new Error('Replay requires a regular case file.');
  const boot = replay ? null : seedCorpus();
  const oracle = run(python, ['-B', join(here, 'prepare_oracle.py'), oracleDir], 'oracle', 300_000);
  const executable = buildRustHarness(run, here, target, 'signature_verification_differential', mode);
  const campaign = replay ? [replay, '-runs=1'] : [
    ...corpusInputs(boot.directory, family), `-max_total_time=${budget}`, '-max_len=5128', '-keep_seed=1',
  ];
  const executed = run(executable, [...campaign, `-seed=${seed}`, '-timeout=10', '-rss_limit_mb=2048',
    '-print_final_stats=1', `-artifact_prefix=${failures}${sep}`],
    'positive', ((budget ?? 1) + 20) * 1000);
  const stats = engineStats(executed.log);
  if ((!replay && !(stats.inputs > 0)) || (mode === 'asan' && !stats.edgeCounters)) {
    throw new Error('Expected libFuzzer execution statistics for the requested mode; see positive.log.');
  }
  const coverage = mode === 'source-coverage'
    ? summarizeSourceCoverage(run, executable, rawProfile, work,
      [join(provider, 'rust/src/lib.rs'), join(here, 'fuzz_targets/differential.rs')])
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
