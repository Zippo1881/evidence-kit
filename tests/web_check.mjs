// Used by test_web.py: runs the browser verifier under Node on each bundle given.
// Usage: node web_check.mjs <expected-fingerprint-or-"-"> <bundle> [<bundle> ...]
import { readFile } from "node:fs/promises";
import { verifyBundle } from "../web/verify.js";

const [expected, ...paths] = process.argv.slice(2);
const results = {};
for (const p of paths) {
  const b = await readFile(p);
  const buf = b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
  const r = await verifyBundle(buf, expected === "-" ? null : expected);
  results[p] = { ok: r.ok, errors: r.errors, warnings: r.warnings, fingerprint: r.fingerprint };
}
console.log(JSON.stringify(results));
