import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, delimiter, dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildRustHarness, corpusInputs, engineStats, summarizeSourceCoverage } from '../../fuzz-support.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '../../../..');
const providerSource = join(root, 'src/internal/providers/aes-modes/rust/src/lib.rs');
const harnessSource = join(here, 'fuzz_targets/differential.rs');
const args = process.argv.slice(2);
const modes = ['native', 'source-coverage', 'asan'];
const mode = args[0]?.startsWith('--') && modes.includes(args[0].slice(2))
  ? args.shift().slice(2) : 'native';
let input = null;
let budget;
if (args[0] === '--replay' && args.length === 2) {
  input = resolve(args[1]);
} else if (args.length <= 1) {
  budget = Number(args[0] ?? 5);
}
const seed = Number(process.env.ABC_FUZZ_SEED ?? 95);
if ((!input && (!Number.isInteger(budget) || budget < 1 || budget > 600)) ||
    !Number.isInteger(seed) || seed < 1 || seed > 0xffffffff) {
  console.error('Usage: node tools/verification/aes-modes/fuzz/run.mjs [--native|--source-coverage|--asan] [seconds (1–600) | --replay case-file]');
  console.error('ABC_FUZZ_SEED may be an integer from 1 to 4294967295.');
  process.exit(2);
}
if (mode === 'asan' && process.platform !== 'linux') {
  console.error('The AddressSanitizer fuzz mode requires a Linux host.');
  process.exit(2);
}

const family = 'aes-modes';
const artifactRoot = process.env.ABC_ARTIFACT_DIR ?? join(root, '.abc');
const output = resolve(artifactRoot, `${family}-fuzz`);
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
  ABC_AES_MODES_ORACLE: join(oracleDir, windows ? 'checks.dll' : 'checks.so'),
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

function corpus() {
  const directory = join(work, 'corpus');
  mkdirSync(directory);
  const vectors = readFileSync(join(root, 'src/internal/providers/aes-modes/vectors.txt'), 'ascii');
  const seen = new Set();
  let files = 0;
  function write(id, operation, key, context, payload, selector) {
    const header = Buffer.alloc(69);
    header[0] = id - 1;
    header[1] = operation | ((selector * 8) & 0x78);
    header[2] = context.length;
    header.writeUInt16LE(selector, 3);
    key.copy(header, 5);
    writeFileSync(join(directory, `profile-${String(id).padStart(2, '0')}-${files++}`),
      Buffer.concat([header, context, payload]));
  }
  for (const line of vectors.split(/\r?\n/)) {
    if (!line || line.startsWith('#')) continue;
    const [idText, keyHex, contextHex, inputHex, outputHex] = line.split('|');
    const id = Number(idText);
    const [key, context, payload, ciphertext] = [keyHex, contextHex, inputHex, outputHex]
      .map(hex => Buffer.from(hex, 'hex'));
    if (context.length > 64 || payload.length > 1024 || ciphertext.length > 1024) continue;
    write(id, 0, key, context, payload, files);
    if (!seen.has(id)) {
      if (id < 7 || id > 9) write(id, 4, key, context, ciphertext, files);
      write(id, 5, key, context, payload, files);
      write(id, 6, key, context, payload, files);
      seen.add(id);
    }
  }
  if (seen.size !== 20) throw new Error('Expected vector seeds for all 20 AES profiles.');
  return { directory, files };
}

const common = {
  seed, inputBudgetSeconds: budget ?? null, replay: input, path: work, logs,
  platform: process.platform, architecture: process.arch, buildMode: mode,
  sanitizer: mode === 'asan' ? 'address' : 'none',
  guidance: mode === 'asan' ? 'edge' : 'none',
};
let result;
try {
  if (input && !statSync(input).isFile()) throw new Error('Replay requires a regular case file.');
  const boot = input ? null : corpus();
  const oracle = run(python, ['-B', join(here, 'prepare_oracle.py'), oracleDir], 'oracle', 300_000);
  const executable = buildRustHarness(run, here, target, 'aes_modes_differential', mode);
  const positives = input ? [input, '-runs=1'] : [
    ...corpusInputs(boot.directory, family),
    `-max_total_time=${budget}`, '-max_len=1157', '-keep_seed=1',
  ];
  const executed = run(executable, [...positives, `-seed=${seed}`, '-timeout=10', '-rss_limit_mb=2048',
    '-print_final_stats=1', `-artifact_prefix=${failures}${sep}`], 'positive', ((budget ?? 1) + 20) * 1000);
  const stats = engineStats(executed.log);
  if ((!input && !(stats.inputs > 0)) || (mode === 'asan' && !stats.edgeCounters)) {
    throw new Error('Expected libFuzzer execution statistics for the requested mode; see positive.log.');
  }
  const coverage = mode === 'source-coverage'
    ? summarizeSourceCoverage(run, executable, rawProfile, work, [providerSource, harnessSource])
    : undefined;
  result = {
    ...common, ...stats, status: 'passed', executable, profiles: 20,
    oracle: oracle.stdout.trim(), bootCorpusFiles: boot?.files ?? 0,
    elapsedMs: executed.elapsedMs, sourceCoverage: coverage,
  };
} catch (error) {
  result = { ...common, status: 'not_passed', error: error.message };
  process.exitCode = 1;
}
writeFileSync(join(work, 'result.json'), `${JSON.stringify(result, null, 2)}\n`);
console.log(JSON.stringify(result));
