// Runs entries of a langc Wasm module and prints each result as `langc eval`
// does: a number, `STATUS [WORDS...]`, or `trap` when the module traps.
// Usage: node test/run-wasm.mjs FILE NAME [ARGS...]
//        node test/run-wasm.mjs FILE -   (one call line on stdin per call)
import { readFileSync } from "node:fs";

const [file, name, ...args] = process.argv.slice(2);
if (file === undefined || name === undefined) {
  process.stderr.write("usage: node test/run-wasm.mjs FILE NAME [ARGS...] | FILE -\n");
  process.exit(2);
}
const instance = new WebAssembly.Instance(new WebAssembly.Module(readFileSync(file)), {});

const readWords = (dv, byteOff, count) => {
  const out = [];
  for (let i = 0; i < count; i++) out.push(dv.getBigUint64(byteOff + 8 * i, true));
  return out;
};

// A Word argument (S8b) has the eval form 31w or 0x1fw: the w is dropped.
// S9a host tokens:
// - `at:B:W,W,...` writes u64 words at byte offset B (memory is zeroed first).
// - `out:N` reads N u64 words at byte 0 on status 0.
// - `err:E` reads E u64 words at byte 0 on status 2 (Verdict reason, Q-S9a-1).
// - `mem:B:N` reads N u64 words at byte B on status 0.
const call = ([entry, ...words]) => {
  const fn = instance.exports[entry];
  if (typeof fn !== "function") throw new Error(`no exported entry '${entry}'`);
  try {
    const writes = [];
    const mems = [];
    const argv = [];
    let outCount = 0;
    let errCount = 0;
    let host = false;
    for (const w of words) {
      if (w.startsWith("at:")) {
        const [, at, list] = w.split(":");
        writes.push([Number(at), list.split(",").map((x) => BigInt.asUintN(64, BigInt(x.replace(/w$/, ""))))]);
        host = true;
      } else if (/^out:\d+$/.test(w)) {
        outCount = Number(w.slice(4));
        host = true;
      } else if (/^err:\d+$/.test(w)) {
        errCount = Number(w.slice(4));
        host = true;
      } else if (/^mem:\d+:\d+$/.test(w)) {
        const [, at, n] = w.split(":");
        mems.push([Number(at), Number(n)]);
        host = true;
      } else {
        argv.push(BigInt(w.replace(/w$/, "")));
      }
    }
    if (host) {
      // Zero memory before each host call so batched rows stay isolated.
      new Uint8Array(instance.exports.memory.buffer).fill(0);
      const dv = new DataView(instance.exports.memory.buffer);
      for (const [at, vals] of writes) {
        for (let i = 0; i < vals.length; i++) dv.setBigUint64(at + 8 * i, vals[i], true);
      }
    }
    const status = BigInt.asUintN(64, fn(...argv));
    if (!host) return status.toString();
    const dv = new DataView(instance.exports.memory.buffer);
    const extra = [];
    if (status === 0n) {
      if (outCount > 0) extra.push(...readWords(dv, 0, outCount));
      for (const [at, n] of mems) extra.push(...readWords(dv, at, n));
    } else if (status === 2n && errCount > 0) {
      extra.push(...readWords(dv, 0, errCount));
    }
    return [status, ...extra].join(" ");
  } catch (e) {
    if (e instanceof WebAssembly.RuntimeError) return "trap";
    throw e;
  }
};

const calls = name === "-"
  ? readFileSync(0, "utf8").split("\n").map((line) => line.trim()).filter((line) => line !== "").map((line) => line.split(/\s+/))
  : [[name, ...args]];
process.stdout.write(calls.map((c) => call(c) + "\n").join(""));
