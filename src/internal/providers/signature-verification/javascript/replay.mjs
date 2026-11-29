import { readFile } from "node:fs/promises";

const hashes = ["sha256", "sha384", "sha512"];
const profiles = [
  ...[2048, 3072].flatMap(bits =>
    ["pkcs1", "pss"].flatMap(scheme => hashes.map(digest => `rsa${bits}-${scheme}-${digest}`))
  ),
  "rsa4096-pkcs1-sha256", "rsa4096-pss-sha512",
  ...hashes.map(digest => `ecdsa-p384-${digest}`),
  "ecdsa-p521-sha512", "ecdsa-secp256k1-sha256", "ecdsa-p256-sha384",
];
const sizes = [16, 256, 4096];
const repetitions = 100;

export async function run(language, extension) {
  const [fixture, mode] = process.argv.slice(2);
  if (!fixture || (mode !== undefined && mode !== "--bench")) {
    throw new Error("Usage: check <vectors> [--bench]");
  }
  const sdks = await Promise.all(profiles.map(name => import(new URL(
    `../../../../crypto/signature/${name}/impl/${language}/index.${extension}`,
    import.meta.url,
  ))));
  const workloads = new Map();
  let count = 0;
  const source = await readFile(fixture, "ascii");
  for (const line of source.split(/\r?\n/)) {
    if (!line || line.startsWith("#")) continue;
    const [index, keyHex, messageHex, signatureHex, outcome] = line.split("|");
    const id = Number(index) - 1;
    const input = [keyHex, messageHex, signatureHex].map(hex => Buffer.from(hex, "hex"));
    const { verify } = sdks[id];
    if (verify(...input) !== (outcome === "1")) {
      throw new Error(`${profiles[id]}: unexpected result at corpus case ${count + 1}`);
    }
    count++;
    const size = input[1].length;
    const workload = `${profiles[id]},${size}`;
    if (outcome === "1" && sizes.includes(size) && !workloads.has(workload)) {
      workloads.set(workload, () => verify(...input));
    }
  }
  if (workloads.size !== profiles.length * sizes.length) {
    throw new Error("The corpus is missing a valid workload");
  }

  if (mode === "--bench") {
    console.log("profile,workload_size,repetitions,elapsed_ns");
    for (const [name, verify] of workloads) {
      const start = process.hrtime.bigint();
      for (let index = 0; index < repetitions; index++) {
        if (!verify()) throw new Error(`${name}: benchmark verification failed`);
      }
      console.log(`${name},${repetitions},${process.hrtime.bigint() - start}`);
    }
  } else {
    console.log(`${count} signature verification cases passed (${language})`);
  }
}
