// Reproduce the fixed, synthetic binary64 corpus oracle with Node.js.
// No network, dependencies, production data or signing keys.
const crypto = require("node:crypto");
const report = crypto.createHash("sha256");
let count = 0;
for (let i = 0; i < 2048; i++) {
  const raw = crypto.createHash("sha256").update("verasnap-numeric-vector:" + i, "ascii").digest().subarray(0, 8);
  const n = raw.readDoubleBE();
  if (!Number.isFinite(n)) continue;
  report.update(raw.toString("hex") + ":" + JSON.stringify(n) + "\n", "ascii");
  count++;
}
const digest = report.digest("hex");
console.log(JSON.stringify({ node: process.version, count, digest }));
if (count !== 2048 || digest !== "94272158ae222807b98a8764093b17403044c964b630d34caeba36d388dc4a02") process.exitCode = 1;
