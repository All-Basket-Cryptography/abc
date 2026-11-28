import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { delimiter, dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, '../../..');
const verification = 'tools/verification';
const spec = 'src/crypto/aead/chacha20-poly1305/spec';
const target = 'x86_64-unknown-linux-gnu';
const proofs = [
  [`${verification}/poly1305/Poly1305Incremental.lean`, 'Abc.Refine.Poly1305.Incremental',
    ['source_start_represents', 'source_update_represents', 'source_finish_represents']],
  [`${spec}/ChaCha20Poly1305ProviderBytes.lean`, '', []],
  [`${spec}/ChaCha20Poly1305PolyProvider.lean`, 'Abc.Refine.ChaCha20Poly1305.PolyProvider',
    ['source_tag_matches_rfc', 'source_start_runs', 'source_update_runs', 'source_mac_trace_runs', 'sourceMac_refines']],
  [`${spec}/ChaCha20Poly1305StreamProvider.lean`, 'Abc.Refine.ChaCha20Poly1305.StreamProvider',
    ['sourceStream_applies', 'sourceStream_rejects', 'sourceStream_refines_x64']],
  [`${spec}/ChaCha20Poly1305Concrete.lean`, 'Abc.Refine.ChaCha20Poly1305.Concrete',
    ['seal_refines_rfc', 'open_refines_rfc', 'open_keeps_rejected_ciphertext', 'open_seal_restores_plaintext',
      'mac_uses_extracted_finalizer']],
];
const permitted = new Set(['propext', 'Classical.choice', 'Quot.sound']);
const hash = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');
const read = (file) => JSON.parse(readFileSync(file, 'utf8'));

function verifyInputs(digests) {
  for (const [file, expected] of Object.entries(digests)) {
    if (hash(join(repo, file)) !== expected) throw new Error(`Proof input changed: ${file}`);
  }
}

function importObjects(source, destination) {
  for (const entry of readdirSync(source, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.olean')) continue;
    const input = join(entry.parentPath, entry.name);
    const output = join(destination, relative(source, input));
    if (existsSync(output)) {
      if (hash(output) !== hash(input)) throw new Error(`Conflicting Lean objects for ${entry.name}`);
    } else {
      mkdirSync(dirname(output), { recursive: true });
      copyFileSync(input, output);
    }
  }
}

function check(streamPath, aeneasRoot) {
  if (!streamPath || !aeneasRoot) throw new Error('Supply the ChaCha20 replay receipt and ABC_AENEAS_ROOT');
  const output = join(repo, '.abc/chacha20-aead-composition');
  mkdirSync(output, { recursive: true });
  const work = mkdtempSync(join(output, 'run-'));
  const report = { status: 'failed', target, axioms: {} };
  const reportFile = join(work, 'result.json');
  const proofInputs = Object.fromEntries(
    [`${verification}/chacha20/aead.mjs`, ...proofs.map(([file]) => file)].map((file) => [file, hash(join(repo, file))]));
  report.proofInputs = proofInputs;

  function run(label, command, args, cwd = repo, env = {}) {
    const result = spawnSync(command, args, { cwd, env: { ...process.env, ...env }, encoding: 'utf8',
      timeout: 600_000, maxBuffer: 16 * 1024 * 1024 });
    const log = join(work, `${label}.log`);
    writeFileSync(log, `${JSON.stringify([command, ...args])}\n${result.stdout ?? ''}${result.stderr ?? ''}${result.error?.message ?? ''}`);
    if (result.status !== 0) throw new Error(`${label} failed. See ${log}`);
    return result.stdout.trim();
  }

  try {
    const streamReceipt = resolve(streamPath);
    const stream = read(streamReceipt);
    if (stream.status !== 'block_from_bytes_refinement_checked' ||
        stream.sourceStream?.status !== 'exact_source_refinement_checked' || stream.target !== target) {
      throw new Error('Expected the checked x86-64 ChaCha20 stream');
    }
    verifyInputs(stream.sources);
    const backend = join(resolve(aeneasRoot), 'backends/lean');
    const charon = join(resolve(aeneasRoot), 'charon/bin/charon');
    const leanPath = run('lean-path', 'lake', ['env', 'node', '-p', 'process.env.LEAN_PATH'], backend);
    const polyExtract = JSON.parse(run('poly1305-extraction', process.execPath,
      [`${verification}/poly1305/check.mjs`]));
    const poly = JSON.parse(run('poly1305-proof', process.execPath,
      [`${verification}/poly1305/replay.mjs`, polyExtract.path], repo, { LEAN_PATH: leanPath }));
    if (poly.status !== 'poly1305_source_refinement_checked' || poly.target !== target) {
      throw new Error('Expected the checked x86-64 Poly1305 API');
    }
    const aeadObjects = join(work, 'aead-objects');
    const aead = JSON.parse(run('aead-source', 'python3',
      ['-B', '-m', 'tools.verification.chacha20-poly1305.check', '--charon', charon, '--check-mutants',
        '--objects', aeadObjects]));
    if (aead.target !== target || Object.keys(aead.theorems ?? {}).length !== 20 ||
        Object.keys(aead.negative_checks ?? {}).length !== 4) {
      throw new Error('The AEAD replay did not supply the whole source proof');
    }
    const objects = join(work, 'objects');
    for (const imports of [join(dirname(streamReceipt), 'objects'), poly.path, aeadObjects]) {
      importObjects(imports, objects);
    }
    const env = { LEAN_PATH: [objects, leanPath].join(delimiter) };
    for (const [file, namespace, names] of proofs) {
      const name = file.split('/').at(-1).slice(0, -5);
      const printed = run(name, 'lean', ['-j2', '-DwarningAsError=true', `--root=${repo}`, '-o',
        join(objects, `${name}.olean`), join(repo, file)], repo, env);
      const axes = new Map([...printed.matchAll(/^'([^']+)' (?:depends on axioms:\s*\[([^\]]*)\]|does not depend on any axioms)\r?$/gm)]
        .map((entry) => [entry[1], entry[2]?.split(',').map((axiom) => axiom.trim()) ?? []]));
      for (const theorem of names) {
        const claim = `${namespace}.${theorem}`;
        const dependencies = axes.get(claim);
        if (!dependencies || dependencies.some((axiom) => !permitted.has(axiom))) {
          throw new Error(`Missing or unexpected axiom audit for ${claim}`);
        }
        report.axioms[claim] = dependencies;
      }
    }
    verifyInputs(proofInputs);
    report.stream = hash(streamReceipt);
    report.poly1305 = hash(join(poly.path, 'result.json'));
    report.aead = hash(join(aead.path, 'result.json'));
    report.status = 'concrete_chacha20_poly1305_refinement_checked';
  } catch (error) {
    report.error = error.message;
    console.error(error.message);
    process.exitCode = 1;
  }
  writeFileSync(reportFile, `${JSON.stringify(report, null, 2)}\n`);
  console.log(JSON.stringify({ ...report, path: work }));
}

check(process.argv[2], process.env.ABC_AENEAS_ROOT);
