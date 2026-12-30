// The contract cases (cases.json) through the TypeScript SDK, as published:
// it imports the built bundle, so run `npm run build` in sdk/typescript
// first. RELINK_CONTRACT_URL and RELINK_CONTRACT_KEY name the server and an
// API key. Prints TAP and exits 1 if any case fails.
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { RelinkClient, RelinkError } from "../typescript/dist/index.js";

const here = new URL(".", import.meta.url);
const suite = JSON.parse(readFileSync(new URL("cases.json", here), "utf8"));

// ----- the shared rules: matching and substitution (README.md) -----

function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/** Why `actual` does not match `expected`, or null if it does. */
function mismatch(expected, actual, path = "$") {
  if (isObject(expected) && "$includes" in expected) {
    if (!Array.isArray(actual)) return `${path}: expected a list`;
    for (const [i, want] of expected.$includes.entries()) {
      if (!actual.some((a) => mismatch(want, a) === null)) return `${path}: no element matches $includes[${i}]`;
    }
    return null;
  }
  if (isObject(expected) && "$excludes" in expected) {
    if (!Array.isArray(actual)) return `${path}: expected a list`;
    for (const [i, bad] of expected.$excludes.entries()) {
      if (actual.some((a) => mismatch(bad, a) === null)) return `${path}: an element matches $excludes[${i}]`;
    }
    return null;
  }
  if (isObject(expected)) {
    if (!isObject(actual)) return `${path}: expected an object, got ${JSON.stringify(actual)}`;
    for (const [k, want] of Object.entries(expected)) {
      const p = `${path}.${k}`;
      if (want === null) {
        if (actual[k] !== undefined && actual[k] !== null) return `${p}: expected null, got ${JSON.stringify(actual[k])}`;
        continue;
      }
      if (!(k in actual)) return `${p}: missing`;
      const m = mismatch(want, actual[k], p);
      if (m !== null) return m;
    }
    return null;
  }
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual)) return `${path}: expected a list, got ${JSON.stringify(actual)}`;
    if (actual.length !== expected.length) return `${path}: expected ${expected.length} elements, got ${actual.length}`;
    for (let i = 0; i < expected.length; i++) {
      const m = mismatch(expected[i], actual[i], `${path}[${i}]`);
      if (m !== null) return m;
    }
    return null;
  }
  return expected === actual ? null : `${path}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`;
}

function lookup(value, path) {
  let v = value;
  for (const part of path) {
    if (v === null || typeof v !== "object" || !(part in v)) return undefined;
    v = v[part];
  }
  return v;
}

/** `${run}`, `${etag:NAME}` and `${NAME.field...}` in every string. */
function substitute(value, vars) {
  if (typeof value === "string") {
    return value.replace(/\$\{([^}]+)\}/g, (_, ref) => {
      if (ref === "run") return vars.run;
      if (ref.startsWith("etag:")) {
        const t = vars.etags.get(ref.slice(5));
        if (t === undefined) throw new Error(`no ETag saved as ${ref.slice(5)}`);
        return t;
      }
      const [name, ...path] = ref.split(".");
      const v = vars.saved.has(name) ? lookup(vars.saved.get(name), path) : undefined;
      if (typeof v !== "string" && typeof v !== "number") throw new Error(`nothing to substitute for \${${ref}}`);
      return String(v);
    });
  }
  if (Array.isArray(value)) return value.map((v) => substitute(v, vars));
  if (isObject(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, substitute(v, vars)]));
  return value;
}

// ----- the operations, through the SDK -----

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function collect(it) {
  const out = [];
  for await (const x of it) out.push(x);
  return out;
}

async function waitForJob(client, job) {
  const deadline = Date.now() + 60_000;
  for (;;) {
    job = await client.getJob(job.id);
    if (job.state !== "queued" && job.state !== "running") return job;
    if (Date.now() > deadline) throw new Error(`job ${job.id} still ${job.state} after 60 s`);
    await sleep(200);
  }
}

const cond = (a) => (a.if_match === undefined ? {} : { ifMatch: a.if_match });

/** Runs one operation; returns [result, resource it returned (for its ETag)]. */
async function perform(client, op, a) {
  switch (op) {
    case "create_link": {
      const o = a.idempotency_key === undefined ? {} : { idempotencyKey: a.idempotency_key };
      const l = await client.createLink(a.body, o);
      return [l, l];
    }
    case "get_link": {
      const l = await client.getLink(a.code);
      return [l, l];
    }
    case "update_link": {
      const l = await client.updateLink(a.code, a.body, cond(a));
      return [l, l];
    }
    case "delete_link":
      await client.deleteLink(a.code, cond(a));
      return [null, null];
    case "list_links": {
      const p = {};
      for (const k of ["tag", "folder", "q", "limit"]) if (a[k] !== undefined) p[k] = a[k];
      return [await collect(client.iterateLinks(p)), null];
    }
    case "link_stats": {
      const p = {};
      for (const k of ["from", "to"]) if (a[k] !== undefined) p[k] = a[k];
      return [await client.linkStats(a.code, p), null];
    }
    case "import": {
      const job = await client.createImport(a.content, a.format);
      return [await waitForJob(client, job), null];
    }
    case "create_domain": {
      const d = await client.createDomain({ hostname: a.hostname });
      return [d, d];
    }
    case "get_domain": {
      const d = await client.getDomain(a.hostname);
      return [d, d];
    }
    case "list_domains":
      return [await client.listDomains(), null];
    case "delete_domain":
      await client.deleteDomain(a.hostname, cond(a));
      return [null, null];
    default:
      throw new Error(`unknown operation ${op}`);
  }
}

async function runCase(client, c, run) {
  const vars = { run, saved: new Map(), etags: new Map() };
  for (const [i, step] of c.steps.entries()) {
    const where = `step ${i + 1} (${step.op})`;
    const args = substitute(step.args, vars);
    let result;
    let resource;
    try {
      [result, resource] = await perform(client, step.op, args);
    } catch (e) {
      if (!(e instanceof RelinkError)) throw e;
      const want = step.expect?.error;
      if (want === undefined) return `${where}: failed with ${e.code} (HTTP ${e.status}): ${e.message}`;
      if (e.code !== want.code || e.status !== want.status) {
        return `${where}: expected ${want.code} (HTTP ${want.status}), got ${e.code} (HTTP ${e.status})`;
      }
      continue;
    }
    if (step.expect?.error !== undefined) {
      return `${where}: expected ${step.expect.error.code}, but it succeeded`;
    }
    if (step.expect?.result !== undefined) {
      const m = mismatch(substitute(step.expect.result, vars), result);
      if (m !== null) return `${where}: ${m}`;
    }
    if (step.save !== undefined) {
      vars.saved.set(step.save, result);
      const etag = resource === null ? undefined : client.etagOf(resource);
      if (etag !== undefined) vars.etags.set(step.save, etag);
    }
  }
  return null;
}

// ----- main -----

const failures = [];
for (const [i, check] of suite.matcher_checks.entries()) {
  if ((mismatch(check.expected, check.actual) === null) !== check.match) failures.push(`matcher check ${i + 1}`);
}
if (failures.length > 0) {
  console.log(`Bail out! the matcher disagrees with ${failures.join(", ")}`);
  process.exit(1);
}

const url = process.env.RELINK_CONTRACT_URL;
const key = process.env.RELINK_CONTRACT_KEY;
if (!url || !key) {
  console.log("Bail out! set RELINK_CONTRACT_URL and RELINK_CONTRACT_KEY");
  process.exit(1);
}
const client = new RelinkClient({ baseUrl: url, apiKey: key });
const run = "ts" + randomBytes(4).toString("hex");
console.log(`TAP version 13\n1..${suite.cases.length}\n# typescript, run ${run}`);
let failed = 0;
for (const [i, c] of suite.cases.entries()) {
  let why;
  try {
    why = await runCase(client, c, run);
  } catch (e) {
    why = String(e?.stack ?? e);
  }
  if (why === null) {
    console.log(`ok ${i + 1} - ${c.name}`);
  } else {
    failed++;
    console.log(`not ok ${i + 1} - ${c.name}\n  # ${why.replaceAll("\n", "\n  # ")}`);
  }
}
process.exit(failed === 0 ? 0 : 1);
