import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const runners = {
  sha256: 'src/crypto/hash/sha256/impl/rust/fuzz/run.mjs',
  aead: 'tools/verification/aead/fuzz/run.mjs',
  'aes-modes': 'tools/verification/aes-modes/fuzz/run.mjs',
  interop: 'tools/verification/interop/fuzz/run.mjs',
  'signature-verification': 'tools/verification/signature-verification/fuzz/run.mjs',
};

const { values, positionals } = parseArgs({
  options: {
    mode: { type: 'string', default: 'native' },
    seconds: { type: 'string', default: '5' },
    jobs: { type: 'string', default: '2' },
  },
  allowPositionals: true,
});
const mode = values.mode;
const seconds = Number(values.seconds);
const jobs = Number(values.jobs);
const families = positionals.length ? [...new Set(positionals)] : Object.keys(runners);
if (!['native', 'source-coverage', 'asan'].includes(mode) ||
    !Number.isInteger(seconds) || seconds < 1 || seconds > 600 ||
    !Number.isInteger(jobs) || jobs < 1 || jobs > 4 ||
    families.some(family => !Object.hasOwn(runners, family))) {
  console.error('Usage: node tools/verification/fuzz-suite.mjs [--mode native|source-coverage|asan] [--seconds 1–600] [--jobs 1–4] [family ...]');
  console.error(`Families: ${Object.keys(runners).join(' ')}`);
  process.exit(2);
}

const output = resolve(process.env.ABC_ARTIFACT_DIR ?? join(root, '.abc'), 'fuzz-suite');
mkdirSync(output, { recursive: true });
const work = mkdtempSync(join(output, 'run-'));

function execute(family) {
  return new Promise(resolveResult => {
    const start = performance.now();
    const child = spawn(process.execPath, [runners[family], `--${mode}`, String(seconds)], {
      cwd: root,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', chunk => {
      stdout += chunk;
      process.stdout.write(chunk);
    });
    child.stderr.pipe(process.stderr, { end: false });
    child.once('error', error => {
      console.error(`${family}: ${error.message}`);
      resolveResult({ family, exitCode: 1, error: error.message, elapsedMs: Math.round(performance.now() - start) });
    });
    child.once('close', (code, signal) => {
      let report;
      try {
        report = JSON.parse(stdout.trim());
      } catch {
        // The runner can fail before it has a result. Its exit status still counts.
      }
      const elapsedMs = Math.round(performance.now() - start);
      const fuzzElapsedMs = report?.elapsedMs ?? null;
      const inputs = report?.inputs ?? null;
      resolveResult({
        family, exitCode: code ?? 1, signal, elapsedMs, inputs, fuzzElapsedMs,
        overheadMs: fuzzElapsedMs === null ? null : Math.max(0, elapsedMs - fuzzElapsedMs),
        inputsPerSecond: inputs === null || !fuzzElapsedMs ? null : Math.round(inputs * 1000 / fuzzElapsedMs),
        edgeCounters: report?.edgeCounters ?? null,
        coveredEdges: report?.coveredEdges ?? null,
        artifact: report?.path ?? null,
      });
    });
  });
}

const start = performance.now();
const results = new Array(families.length);
let next = 0;
const workers = Math.min(jobs, families.length);
await Promise.all(Array.from({ length: workers }, async () => {
  for (let index = next++; index < families.length; index = next++) {
    results[index] = await execute(families[index]);
  }
}));
const passed = results.every(result => result.exitCode === 0);
const report = {
  status: passed ? 'passed' : 'not_passed',
  mode, secondsPerFamily: seconds, workers, elapsedMs: Math.round(performance.now() - start),
  results, path: work,
};
writeFileSync(join(work, 'result.json'), `${JSON.stringify(report, null, 2)}\n`);
console.log(JSON.stringify(report));
process.exitCode = passed ? 0 : 1;
