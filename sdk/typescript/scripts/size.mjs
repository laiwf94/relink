// The published bundle's budget: the JavaScript in dist/ (what an import
// loads; the .d.ts files are for the type checker only), unminified, must be
// under 15 KB. Run after `npm run build`.
import { readdirSync, readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";

const BUDGET = 15 * 1024;
const dir = new URL("../dist/", import.meta.url);
const files = readdirSync(dir).filter((f) => f.endsWith(".js")).sort();
if (!files.includes("index.js")) {
  console.error("dist/index.js is missing; run npm run build first");
  process.exit(1);
}
let raw = 0;
const all = [];
for (const f of files) {
  const bytes = readFileSync(new URL(f, dir));
  raw += bytes.length;
  all.push(bytes);
  console.log(`${f.padEnd(12)} ${String(bytes.length).padStart(6)} B`);
}
const gzip = gzipSync(Buffer.concat(all), { level: 9 }).length;
console.log(`total        ${String(raw).padStart(6)} B (${gzip} B gzipped); budget ${BUDGET} B`);
if (raw >= BUDGET) {
  console.error(`over budget by ${raw - BUDGET + 1} B`);
  process.exit(1);
}
