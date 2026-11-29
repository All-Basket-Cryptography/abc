import { mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

// libFuzzer learns into its first corpus. With an external corpus configured,
// the per-run seeds stay intact and serve as the second, read-only input.
export function corpusInputs(seedDirectory, family) {
  if (!process.env.ABC_FUZZ_CORPUS_DIR) return [seedDirectory];
  const learned = resolve(process.env.ABC_FUZZ_CORPUS_DIR, family);
  mkdirSync(learned, { recursive: true });
  return [learned, seedDirectory];
}

export function engineStats(log) {
  const done = /^Done (\d+) runs? in (\d+) second\(s\)/m.exec(log);
  const edges = /^#\d+\s+DONE\s+cov:\s*(\d+)\s+ft:\s*(\d+)/m.exec(log);
  const executed = /^stat::number_of_executed_units:\s*(\d+)/m.exec(log);
  const counters = [...log.matchAll(/\((\d+) inline 8-bit counters\)/g)];
  return {
    inputs: executed ? Number(executed[1]) : done ? Number(done[1]) : null,
    engineSeconds: done ? Number(done[2]) : null,
    edgeCounters: counters.reduce((sum, entry) => sum + Number(entry[1]), 0),
    coveredEdges: edges ? Number(edges[1]) : null,
    features: edges ? Number(edges[2]) : null,
  };
}

function checked(result, message) {
  if (result.status !== undefined && result.status !== 0) throw new Error(message);
  return result;
}

export function buildRustHarness(run, fuzzDirectory, target, binary, mode) {
  const windows = process.platform === 'win32';
  const executable = windows ? `${binary}.exe` : binary;
  if (mode === 'native' || mode === 'source-coverage') {
    const linker = windows ? ['--', '-Clink-arg=/include:main'] : [];
    const instrumentation = mode === 'source-coverage'
      ? ['--config', 'build.rustflags=["-Cinstrument-coverage"]'] : [];
    checked(run('cargo', ['+1.92.0', 'rustc', '--locked', '--release', ...instrumentation,
      '--manifest-path', join(fuzzDirectory, 'Cargo.toml'), '--target-dir', target, '--bin', binary, ...linker],
    'build', 300_000), 'Fuzz binary failed to build; see build.log');
    return join(target, 'release', executable);
  }

  const nightly = '+nightly-2026-03-30';
  const info = checked(run('rustc', [nightly, '-vV'], 'toolchain', 30_000), 'Could not determine the Rust host target');
  const host = /^host: (\S+)/m.exec(info.log)?.[1];
  if (!host) throw new Error('Could not determine the Rust host target; see toolchain.log');
  const sanitizer = mode === 'asan' ? 'address' : 'none';
  checked(run('cargo', [nightly, 'fuzz', 'build', '--fuzz-dir', fuzzDirectory, '--target-dir', target,
    '--target', host, '--sanitizer', sanitizer, binary], 'build', 300_000), 'Fuzz binary failed to build; see build.log');
  return join(target, host, 'release', executable);
}

export function summarizeSourceCoverage(run, executable, rawProfile, artifacts, sources) {
  const merged = join(artifacts, 'coverage.profdata');
  checked(run('llvm-profdata', ['merge', '-sparse', rawProfile, '-o', merged], 'coverage-merge', 15_000),
    'LLVM could not merge the runtime profile');
  const exported = checked(run('llvm-cov',
    ['export', '--summary-only', '--instr-profile', merged, executable, ...sources], 'coverage', 15_000),
  'LLVM could not export source coverage');
  const files = JSON.parse(exported.log).data.flatMap(result => result.files);
  if (files.length !== sources.length || files.some(file => !file.summary?.regions?.count)) {
    throw new Error('LLVM exported an incomplete source coverage report');
  }
  return files;
}
