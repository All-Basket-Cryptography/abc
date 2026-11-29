import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const modes = ["cfb8", "cfb128", "ofb", "cbc-cs1", "cbc-cs2", "cbc-cs3", "gmac"];
const profiles = modes.flatMap(mode => [128, 192, 256].map(bits => ({
  name: `aes${bits}-${mode}`,
  category: mode === "gmac" ? "mac" : "cipher",
  sizes: mode.startsWith("cbc") ? [17, 257, 4097] : [16, 256, 4096],
})));
const repetitions = 100;

function exercise(sdk, authentication, key, context, input, expected, label) {
  if (expected === null) {
    if (authentication) {
      assert.throws(() => sdk.authenticate(key, context, input), RangeError, label);
      assert.equal(sdk.verify(key, context, input, new Uint8Array(16)), false, label);
    } else {
      assert.throws(() => sdk.seal(key, context, input), RangeError, label);
      assert.throws(() => sdk.open(key, context, input), RangeError, label);
    }
    return;
  }
  if (authentication) {
    assert.deepEqual(sdk.authenticate(key, context, input), expected, label);
    assert.equal(sdk.verify(key, context, input, expected), true, label);
    const altered = expected.slice();
    altered[0] ^= 1;
    assert.equal(sdk.verify(key, context, input, altered), false, label);
    assert.equal(sdk.verify(key, context, input, expected.subarray(0, 15)), false, label);
  } else {
    assert.deepEqual(sdk.seal(key, context, input), expected, label);
    assert.deepEqual(sdk.open(key, context, expected), Uint8Array.from(input), label);
  }
}

function runBenchmark(workloads) {
  console.log("profile,operation,workload_size,repetitions,elapsed_ns");
  for (const { profile, sdk, key, context, input, output } of workloads.values()) {
    const operations = profile.category === "mac"
      ? {
          authenticate: [() => sdk.authenticate(key, context, input), output],
          verify: [() => sdk.verify(key, context, input, output), true],
        }
      : {
          seal: [() => sdk.seal(key, context, input), output],
          open: [() => sdk.open(key, context, output), Uint8Array.from(input)],
        };
    for (const [operation, [call, expected]] of Object.entries(operations)) {
      let result;
      const start = process.hrtime.bigint();
      for (let count = 0; count < repetitions; count++) result = call();
      const elapsed = process.hrtime.bigint() - start;
      assert.deepEqual(result, expected);
      console.log(`${profile.name},${operation},${input.length},${repetitions},${elapsed}`);
    }
  }
}

export async function replay(language, extension) {
  const [vectors, mode, remaining] = process.argv.slice(2);
  if (!vectors || remaining || (mode !== undefined && mode !== "--bench")) {
    throw new Error("Usage: check <vectors> [--bench]");
  }

  const sdks = await Promise.all(profiles.map(({ category, name }) => import(new URL(
    `../../../../crypto/${category}/${name}/impl/${language}/index.${extension}`,
    import.meta.url,
  ))));
  const workloads = new Map();
  let count = 0;
  for (const line of (await readFile(vectors, "utf8")).split(/\r?\n/)) {
    if (!line || line.startsWith("#")) continue;
    const [id, keyHex, contextHex, inputHex, expectedHex] = line.split("|");
    const index = Number(id) - 1;
    const [key, context, input] = [keyHex, contextHex, inputHex].map(value => Buffer.from(value, "hex"));
    const output = expectedHex === "-" ? null : Uint8Array.from(Buffer.from(expectedHex, "hex"));
    const profile = profiles[index];
    const sdk = sdks[index];
    exercise(sdk, profile.category === "mac", key, context, input, output, `${profile.name}, vector ${++count}`);

    const sample = `${profile.name},${input.length}`;
    if (output !== null && profile.sizes.includes(input.length) && !workloads.has(sample)) {
      workloads.set(sample, { profile, sdk, key, context, input, output });
    }
  }

  if (mode === "--bench") {
    assert.equal(workloads.size, profiles.length * 3, "Missing benchmark vectors");
    runBenchmark(workloads);
  } else {
    console.log(`${count} AES mode vectors passed (${language})`);
  }
}
