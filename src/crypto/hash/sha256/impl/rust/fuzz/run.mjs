import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildRustHarness, corpusInputs, engineStats, summarizeSourceCoverage } from '../../../../../../../tools/verification/fuzz-support.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const algorithm = dirname(here);
const implementationSource = join(algorithm, 'src', 'lib.rs');
const localData = resolve(algorithm, '../../../../../..', '.abc');
const output = resolve(process.env.ABC_ARTIFACT_DIR ?? localData, 'sha256-fuzz');
const args = process.argv.slice(2);
const mode = args[0]?.startsWith('--') ? args.shift().slice(2) : 'edge';
const sourceCoverage = mode === 'source-coverage';
const native = mode === 'native' || sourceCoverage;
const sanitizer = mode === 'asan' ? 'address' : 'none';
const budget = args.length === 0 ? 5 : Number(args[0]);
const seed = Number(process.env.ABC_FUZZ_SEED ?? 95);
if (!['native', 'source-coverage', 'edge', 'asan'].includes(mode)
    || args.length > 1 || !Number.isInteger(budget) || budget < 1 || budget > 600
    || !Number.isInteger(seed) || seed < 1 || seed > 0xffffffff) {
  console.error('Usage: node src/crypto/hash/sha256/impl/rust/fuzz/run.mjs [--native|--source-coverage|--asan] [seconds (1–600)]');
  console.error('ABC_FUZZ_SEED must be an integer between 1 and 4294967295.');
  process.exit(2);
}
if (mode === 'asan' && process.platform !== 'linux') {
  console.error('The AddressSanitizer fuzz mode requires a Linux host.');
  process.exit(2);
}
mkdirSync(output, { recursive: true });
const work = mkdtempSync(join(output, 'run-'));
const logs = process.env.ABC_LOG_DIR ? resolve(process.env.ABC_LOG_DIR, 'sha256-fuzz', basename(work)) : work;
mkdirSync(logs, { recursive: true });
const target = process.env.ABC_FUZZ_TARGET_DIR
  ? resolve(process.env.ABC_FUZZ_TARGET_DIR, 'sha256', mode) : join(work, 'target');
const corpus = join(work, 'corpus');
mkdirSync(corpus);
const boundaries = [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 255, 256, 1024, 4096];
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const seeds = boundaries.map((length) => {
  const input = Buffer.alloc(16 + length);
  input.set([0x80, 0x81, 0xb6, 0, 1, 0x86, 0xc0, 1, 0xbf, 0x80, 127, 0, 0, 0, 0, 0x80]);
  for (let index = 0; index < length; index++) input[16 + index] = (index * 73 + length) % 256;
  const path = join(corpus, `length-${length}`);
  writeFileSync(path, input);
  return { bytes: length, digest: hash(input) };
});

function run(program, processArgs, label, timeout, environment) {
  const start = performance.now();
  const child = spawnSync(program, processArgs, {
    cwd: algorithm, encoding: 'utf8', timeout, maxBuffer: 4 * 1024 * 1024,
    env: { ...process.env, ...environment },
  });
  const log = `${child.stdout ?? ''}${child.stderr ?? ''}${child.error?.message ?? ''}`;
  writeFileSync(join(logs, `${label}.log`), `${JSON.stringify([program, ...processArgs])}\n${log}`);
  if (child.error || child.signal) throw new Error(`${label}: ${child.error?.message ?? child.signal}`);
  return { status: child.status, log, elapsedMs: Math.round(performance.now() - start) };
}

function execute(executable, label, inputs, limits, fault = false) {
  const artifacts = join(work, `${label}-artifacts`);
  mkdirSync(artifacts);
  const engineArgs = [`-seed=${seed}`, '-max_len=4112', '-keep_seed=1', '-timeout=5', '-rss_limit_mb=1024', '-print_final_stats=1',
    `-artifact_prefix=${artifacts}${sep}`, ...limits];
  const profile = join(work, `${label}.profraw`);
  const environment = { ABC_FUZZ_FAULT: fault ? '1' : '0', LLVM_PROFILE_FILE: profile };
  const result = run(executable, [...inputs, ...engineArgs], label, (budget + 15) * 1000, environment);
  return { ...result, profile };
}

try {
  const executable = buildRustHarness(run, here, target, 'differential', mode);
  const inputs = corpusInputs(corpus, 'sha256');
  const correct = execute(executable, 'positive', inputs, [`-max_total_time=${budget}`]);
  if (correct.status !== 0) throw new Error('Positive fuzz run failed; see positive.log');
  const stats = engineStats(correct.log);
  if (!(stats.inputs > 0) || (mode === 'asan' && !stats.edgeCounters)) {
    throw new Error('Expected libFuzzer execution statistics for the requested mode; see positive.log');
  }
  const wrong = execute(executable, 'mutant', [join(corpus, 'length-56')], ['-runs=1'], true);
  if (wrong.status === 0) throw new Error('The differential check accepted the deliberately changed digest');

  const result = {
    status: 'passed', implementation: 'sha256-abc-rust-portable', oracle: 'RustCrypto sha2 0.10.9',
    coverage: sourceCoverage ? 'llvm-source' : native ? 'uninstrumented' : 'llvm-edges', sanitizer,
    ...stats,
    sourceCoverage: sourceCoverage
      ? summarizeSourceCoverage(run, executable, correct.profile, work, [implementationSource])[0].summary
      : undefined,
    inputBudgetSeconds: budget, elapsedMs: correct.elapsedMs, seed, executable,
    mutantExit: wrong.status, corpus: seeds, logs, corpusDirectories: inputs,
  };
  writeFileSync(join(work, 'result.json'), `${JSON.stringify(result, null, 2)}\n`);
  console.log(JSON.stringify({ ...result, path: work }));
} catch (error) {
  const result = { status: 'not_passed', error: error.message, path: work, logs };
  writeFileSync(join(work, 'result.json'), `${JSON.stringify(result, null, 2)}\n`);
  console.error(JSON.stringify(result));
  process.exitCode = 1;
}
