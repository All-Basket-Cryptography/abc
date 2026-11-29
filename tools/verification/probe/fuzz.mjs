import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const probe = dirname(fileURLToPath(import.meta.url));
const output = resolve(probe, '../../..', '.abc', 'probe-fuzz');
const native = process.argv[2] === '--native' && process.argv.length === 3;
if (!native && process.argv.length !== 2) throw new Error('Usage: node tools/verification/probe/fuzz.mjs [--native]');
mkdirSync(output, { recursive: true });
const work = mkdtempSync(join(output, 'run-'));
const root = join(probe, 'rust');
const target = join(work, 'target');
const windows = process.platform === 'win32';
const cases = [[0, 1], [0, 0], [2147483648, 2147483647], [4294967295, 0]];
const corpus = join(work, 'corpus');
mkdirSync(corpus);
const corpusFiles = cases.map(([left, right], index) => {
  const bytes = Buffer.alloc(8);
  bytes.writeUInt32LE(left, 0);
  bytes.writeUInt32LE(right, 4);
  const path = join(corpus, `seed-${index}`);
  writeFileSync(path, bytes);
  return { path, sha256: createHash('sha256').update(bytes).digest('hex') };
});

function logRun(program, args, log, fault = false) {
  const start = performance.now();
  const run = spawnSync(program, args, {
    cwd: root, encoding: 'utf8', timeout: 300_000,
    env: { ...process.env, ABC_FUZZ_FAULT: fault ? '1' : '0' },
  });
  const output = `${run.stdout ?? ''}${run.stderr ?? ''}${run.error?.message ?? ''}`;
  writeFileSync(join(work, `${log}.log`), `${JSON.stringify([program, ...args])}\n${output}`);
  if (run.error || run.signal) throw new Error(`${log} failed to execute: ${run.error?.message ?? run.signal}`);
  return { status: run.status, output, elapsedMs: Math.round(performance.now() - start) };
}

function execute(label, numberOfRuns, inputs, fault = false) {
  const artifacts = join(work, `${label}-artifacts`);
  mkdirSync(artifacts);
  const args = [...inputs, `-runs=${numberOfRuns}`, '-seed=77', '-max_len=8', '-keep_seed=1', '-timeout=5',
    '-rss_limit_mb=1024', '-print_final_stats=1', `-artifact_prefix=${artifacts}${sep}`];
  if (!native) {
    return logRun('cargo', ['+nightly-2026-03-30', 'fuzz', 'run', '--sanitizer', 'none', '--target-dir', target,
      'bounded_add', ...inputs, '--', ...args.slice(inputs.length)], label, fault);
  }
  const executable = join(target, 'release', windows ? 'bounded_add.exe' : 'bounded_add');
  return logRun(executable, args, label, fault);
}

try {
  if (native) {
    const linkOptions = windows ? ['--', '-Clink-arg=/include:main'] : [];
    const build = logRun('cargo', ['+1.92.0', 'rustc', '--locked', '--release', '--manifest-path',
      'fuzz/Cargo.toml', '--target-dir', target, '--bin', 'bounded_add', ...linkOptions], 'build');
    if (build.status !== 0) throw new Error('Fuzz binary failed to build; see build.log');
  }

  const normal = execute('positive', 10_000, [corpus]);
  if (normal.status !== 0) throw new Error('Positive fuzz run failed; see positive.log');
  const wrong = execute('mutant', 1, [corpusFiles[0].path], true);
  if (wrong.status === 0) throw new Error('The differential check accepted the deliberately changed result');

  const count = /Done (\d+) runs\b/.exec(normal.output);
  const report = {
    scope: 'bounded u32 addition on valid input pairs',
    coverage: native ? 'uninstrumented' : 'requested edge counters',
    sanitizer: 'none',
    oracle: 'widened u64 integer addition',
    corpus: corpusFiles.map(({ sha256 }) => sha256),
    seed: 77,
    inputs: count ? Number(count[1]) : null,
    elapsedMs: normal.elapsedMs,
    mutantExit: wrong.status,
  };
  writeFileSync(join(work, 'result.json'), `${JSON.stringify(report, null, 2)}\n`);
  console.log(JSON.stringify({ ...report, path: work }));
} catch (error) {
  console.error(JSON.stringify({ status: 'not_passed', error: error.message, path: work }));
  process.exitCode = 1;
}
