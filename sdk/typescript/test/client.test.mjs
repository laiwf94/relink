// The client's behaviour, against the built bundle (npm run build first):
// requests as sent, retries and their waits, idempotency keys, ETags,
// cursors, errors, cancellation and time limits. The last tests use the
// platform's own fetch against a real HTTP server.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";

import { RelinkClient, RelinkError, parseRetryAfter } from "../dist/index.js";

const KEY = "rlk_" + "ab".repeat(32);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** A fetch that answers from a script and records every call. */
function scripted(...answers) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url: new URL(url), init, headers: init.headers, body: init.body });
    const next = answers.shift();
    if (next === undefined) throw new Error("unexpected request " + url);
    if (next instanceof Error) throw next;
    return typeof next === "function" ? next(url, init) : next;
  };
  return { fetch, calls };
}

const json = (status, body, headers = {}) =>
  new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });

const apiError = (status, code, headers = {}) =>
  json(status, { error: { code, message: `${code} happened`, request_id: "req-1" } }, headers);

function client(fetch, extra = {}) {
  const waits = [];
  const c = new RelinkClient({
    baseUrl: "https://rl.example/",
    apiKey: KEY,
    fetch,
    sleep: async (ms, signal) => {
      waits.push(ms);
      if (signal?.aborted) throw signal.reason;
    },
    ...extra,
  });
  return { c, waits };
}

const LINK = { code: "spring", domain: null, short_url: "https://rl.example/spring" };

test("a read goes to /v2 with the key and workspace, and carries no idempotency key", async () => {
  const { fetch, calls } = scripted(json(200, LINK, { etag: '"18f.3"' }));
  const { c } = client(fetch, { workspace: "42" });
  const link = await c.getLink("spring");
  assert.deepEqual(link, LINK);
  const [call] = calls;
  assert.equal(call.url.href, "https://rl.example/v2/links/spring");
  assert.equal(call.init.method, "GET");
  assert.equal(call.headers.authorization, `Bearer ${KEY}`);
  assert.equal(call.headers.accept, "application/json");
  assert.equal(call.headers["relink-workspace"], "42");
  assert.equal(call.headers["idempotency-key"], undefined);
  assert.equal(call.body, undefined);
  assert.equal(c.etagOf(link), '"18f.3"');
  assert.equal(c.etagOf({}), undefined);
});

test("a link on a custom domain is named by its domain query, and paths are encoded", async () => {
  const { fetch, calls } = scripted(json(200, LINK), json(200, {}), json(200, {}));
  const { c } = client(fetch);
  await c.linkStats({ code: "a-b", domain: "go.example.com" }, { from: "2027-01-01" });
  await c.getDomain("Go.Example.com/x");
  await c.getTemplate("a b");
  assert.equal(calls[0].url.pathname, "/v2/links/a-b/stats");
  assert.equal(calls[0].url.searchParams.get("domain"), "go.example.com");
  assert.equal(calls[0].url.searchParams.get("from"), "2027-01-01");
  assert.equal(calls[0].url.searchParams.has("to"), false);
  assert.equal(calls[1].url.pathname, "/v2/domains/Go.Example.com%2Fx");
  assert.equal(calls[2].url.pathname, "/v2/templates/a%20b");
});

test("every write gets its own random idempotency key and a JSON body", async () => {
  const { fetch, calls } = scripted(json(201, LINK), json(201, LINK), json(202, { id: 1 }));
  const { c } = client(fetch);
  await c.createLink({ url: "https://example.com/" });
  await c.createLink({ url: "https://example.com/" });
  await c.cancelJob(7);
  const keys = calls.map((x) => x.headers["idempotency-key"]);
  for (const k of keys) assert.match(k, UUID);
  assert.equal(new Set(keys).size, 3);
  assert.equal(calls[0].init.method, "POST");
  assert.equal(calls[0].headers["content-type"], "application/json");
  assert.equal(calls[0].body, '{"url":"https://example.com/"}');
  assert.equal(calls[2].url.pathname, "/v2/jobs/7/cancel");
  assert.equal(calls[2].body, undefined);
  assert.equal(calls[2].headers["content-type"], undefined);
});

test("a given idempotency key and If-Match are sent as they are", async () => {
  const { fetch, calls } = scripted(json(200, LINK), json(204));
  const { c } = client(fetch);
  await c.updateLink(LINK, { enabled: false }, { idempotencyKey: "mine-1", ifMatch: '"18f.3"' });
  assert.equal(await c.deleteWebhook(3, { ifMatch: "*" }), undefined);
  assert.equal(calls[0].init.method, "PATCH");
  assert.equal(calls[0].headers["idempotency-key"], "mine-1");
  assert.equal(calls[0].headers["if-match"], '"18f.3"');
  assert.equal(calls[0].url.searchParams.has("domain"), false);
  assert.equal(calls[1].init.method, "DELETE");
  assert.equal(calls[1].headers["if-match"], "*");
});

test("429 waits for Retry-After seconds and retries with the same key", async () => {
  const { fetch, calls } = scripted(
    apiError(429, "resource_exhausted", { "retry-after": "2" }),
    json(201, LINK),
  );
  const { c, waits } = client(fetch);
  assert.deepEqual(await c.createLink({ url: "https://example.com/" }), LINK);
  assert.deepEqual(waits, [2000]);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].headers["idempotency-key"], calls[1].headers["idempotency-key"]);
  assert.equal(calls[1].body, calls[0].body);
});

test("503 honours Retry-After as an HTTP date", async () => {
  const at = new Date(Date.now() + 5000).toUTCString();
  const { fetch } = scripted(apiError(503, "unavailable", { "retry-after": at }), json(200, LINK));
  const { c, waits } = client(fetch);
  await c.getLink("spring");
  assert.equal(waits.length, 1);
  assert.ok(waits[0] > 3000 && waits[0] <= 5000, `waited ${waits[0]}`);
});

test("a key still in use (409 idempotency_in_progress) is retried, other conflicts are not", async () => {
  const { fetch, calls } = scripted(
    apiError(409, "idempotency_in_progress", { "retry-after": "1" }),
    json(201, LINK),
    apiError(409, "already_exists"),
  );
  const { c, waits } = client(fetch);
  await c.createLink({ url: "https://example.com/", alias: "x" });
  assert.deepEqual(waits, [1000]);
  await assert.rejects(c.createLink({ url: "https://example.com/", alias: "x" }), (e) => {
    assert.ok(e instanceof RelinkError);
    assert.equal(e.name, "RelinkError");
    assert.equal(e.status, 409);
    assert.equal(e.code, "already_exists");
    assert.equal(e.message, "already_exists happened");
    assert.equal(e.requestId, "req-1");
    assert.equal(e.retryAfterMs, undefined);
    return true;
  });
  assert.equal(calls.length, 3);
});

test("without Retry-After, waits back off exponentially with jitter", async () => {
  const { fetch } = scripted(
    apiError(503, "unavailable"),
    apiError(503, "unavailable"),
    apiError(503, "unavailable"),
    json(200, LINK),
  );
  const { c, waits } = client(fetch);
  await c.getLink("spring");
  assert.equal(waits.length, 3);
  waits.forEach((w, i) => assert.ok(w >= 0 && w < 250 * 2 ** i, `wait ${i} was ${w}`));
});

test("gives up after maxRetries and throws the last answer", async () => {
  const { fetch, calls } = scripted(
    apiError(429, "resource_exhausted", { "retry-after": "1" }),
    apiError(429, "resource_exhausted", { "retry-after": "1" }),
    apiError(429, "velocity_exceeded", { "retry-after": "3" }),
  );
  const { c, waits } = client(fetch, { maxRetries: 2 });
  await assert.rejects(c.createLink({ url: "https://example.com/" }), {
    status: 429,
    code: "velocity_exceeded",
    retryAfterMs: 3000,
  });
  assert.equal(calls.length, 3);
  assert.deepEqual(waits, [1000, 1000]);
});

test("a Retry-After longer than maxRetryDelayMs is thrown at once, not waited out", async () => {
  const { fetch, calls } = scripted(apiError(429, "resource_exhausted", { "retry-after": "3600" }));
  const { c, waits } = client(fetch, { maxRetryDelayMs: 10_000 });
  await assert.rejects(c.listLinks(), { code: "resource_exhausted", retryAfterMs: 3_600_000 });
  assert.equal(calls.length, 1);
  assert.deepEqual(waits, []);
});

test("other errors are not retried", async () => {
  for (const [status, code] of [
    [400, "invalid_argument"],
    [401, "unauthenticated"],
    [403, "permission_denied"],
    [404, "not_found"],
    [412, "precondition_failed"],
    [422, "idempotency_key_reused"],
    [500, "internal"],
    [502, "bad_gateway"],
    [504, "gateway_timeout"],
  ]) {
    const { fetch, calls } = scripted(apiError(status, code));
    const { c } = client(fetch);
    await assert.rejects(c.updateLink("spring", { enabled: true }), { status, code });
    assert.equal(calls.length, 1, `${status} was retried`);
  }
});

test("an error page that is not the API's JSON gets a code from its status", async () => {
  const page = (status) =>
    new Response("<html>upstream went away</html>", { status, headers: { "content-type": "text/html" } });
  const { fetch } = scripted(page(502), page(418), page(599), json(400, { error: "flat" }));
  const { c } = client(fetch);
  await assert.rejects(c.getLink("a1b"), {
    status: 502,
    code: "bad_gateway",
    message: "<html>upstream went away</html>",
    requestId: "",
  });
  await assert.rejects(c.getLink("a1b"), { status: 418, code: "invalid_argument" });
  await assert.rejects(c.getLink("a1b"), { status: 599, code: "internal" });
  await assert.rejects(c.getLink("a1b"), { status: 400, code: "invalid_argument" });
});

test("a code from a newer server passes through", async () => {
  const { fetch } = scripted(apiError(400, "brand_new_code"));
  const { c } = client(fetch);
  await assert.rejects(c.getLink("a1b"), { code: "brand_new_code" });
});

test("a failed connection is retried for reads and keyed writes, not for imports", async () => {
  const down = () => new TypeError("fetch failed");
  const { fetch, calls } = scripted(down(), json(200, LINK), down(), json(201, LINK), down());
  const { c, waits } = client(fetch);
  await c.getLink("spring");
  await c.createLink({ url: "https://example.com/" });
  assert.equal(waits.length, 2);
  assert.equal(calls[2].headers["idempotency-key"], calls[3].headers["idempotency-key"]);
  await assert.rejects(c.createImport("url\nhttps://example.com/\n", "csv"), TypeError);
  assert.equal(calls.length, 5);
  const imp = calls[4];
  assert.equal(imp.url.pathname, "/v2/jobs/import");
  assert.equal(imp.headers["content-type"], "text/csv");
  assert.equal(imp.headers["idempotency-key"], undefined);
  assert.equal(imp.body, "url\nhttps://example.com/\n");
});

test("an import of NDJSON is sent as application/x-ndjson and is not retried on 503", async () => {
  const { fetch, calls } = scripted(apiError(503, "unavailable", { "retry-after": "1" }));
  const { c } = client(fetch);
  await assert.rejects(c.createImport('{"url":"https://example.com/"}\n', "ndjson"), { status: 503 });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].headers["content-type"], "application/x-ndjson");
});

test("cancelling during a wait stops at once", async () => {
  const ac = new AbortController();
  const { fetch, calls } = scripted(apiError(503, "unavailable", { "retry-after": "10" }));
  // The real sleep, so the abort has a timer to cancel.
  const c = new RelinkClient({ baseUrl: "https://rl.example", apiKey: KEY, fetch });
  const started = Date.now();
  const p = c.getLink("spring", { signal: ac.signal });
  setTimeout(() => ac.abort(new Error("stop")), 20);
  await assert.rejects(p, { message: "stop" });
  assert.ok(Date.now() - started < 2000);
  assert.equal(calls.length, 1);
  // The caller's signal reaches fetch too.
  assert.equal(calls[0].init.signal.aborted, true);
});

test("an already cancelled call is not retried after its fetch fails", async () => {
  const ac = new AbortController();
  ac.abort(new Error("gone"));
  const { fetch, calls } = scripted(new DOMException("aborted", "AbortError"));
  const { c, waits } = client(fetch);
  await assert.rejects(c.getLink("spring", { signal: ac.signal }), { name: "AbortError" });
  assert.equal(calls.length, 1);
  assert.deepEqual(waits, []);
});

test("each attempt has a time limit, and a read that times out is retried", async () => {
  // AbortSignal.timeout's timer does not hold the event loop open (a real
  // fetch's socket would), so this pending fetch holds it.
  const hang = (_url, init) =>
    new Promise((_, reject) => {
      const hold = setTimeout(() => {}, 10_000);
      init.signal.addEventListener("abort", () => {
        clearTimeout(hold);
        reject(init.signal.reason);
      });
    });
  const { fetch, calls } = scripted(hang, hang);
  const { c, waits } = client(fetch, { timeoutMs: 30, maxRetries: 1 });
  await assert.rejects(c.getLink("spring"), { name: "TimeoutError" });
  assert.equal(calls.length, 2);
  assert.equal(waits.length, 1);
});

test("iterators follow cursors to the end, keeping the filters", async () => {
  const page = (codes, next) => json(200, { links: codes.map((code) => ({ code })), next_cursor: next });
  const { fetch, calls } = scripted(page(["a", "b"], "c1"), page(["c"], "c2"), page([], null));
  const { c } = client(fetch);
  const seen = [];
  for await (const l of c.iterateLinks({ limit: 2, tag: "spring" })) seen.push(l.code);
  assert.deepEqual(seen, ["a", "b", "c"]);
  assert.deepEqual(
    calls.map((x) => [...x.url.searchParams].sort()),
    [
      [["limit", "2"], ["tag", "spring"]],
      [["cursor", "c1"], ["limit", "2"], ["tag", "spring"]],
      [["cursor", "c2"], ["limit", "2"], ["tag", "spring"]],
    ],
  );
});

test("breaking out of an iterator fetches no further page", async () => {
  const { fetch, calls } = scripted(
    json(200, { jobs: [{ id: 3 }, { id: 2 }], next_cursor: "x" }),
  );
  const { c } = client(fetch);
  for await (const job of c.iterateJobs()) {
    assert.equal(job.id, 3);
    break;
  }
  assert.equal(calls.length, 1);
});

test("every cursor-paged list has an iterator", async () => {
  const one = (key) => json(200, { [key]: [{ id: 1 }], next_cursor: null });
  const { fetch, calls } = scripted(one("versions"), one("schedules"), one("deliveries"));
  const { c } = client(fetch);
  const all = async (it) => {
    const out = [];
    for await (const x of it) out.push(x);
    return out;
  };
  assert.equal((await all(c.iterateLinkVersions({ code: "v1x", domain: "go.example" }))).length, 1);
  assert.equal((await all(c.iterateLinkSchedules("v1x", { limit: 5 }))).length, 1);
  assert.equal((await all(c.iterateDeliveries(9, { state: "failed" }))).length, 1);
  assert.equal(calls[0].url.pathname, "/v2/links/v1x/versions");
  assert.equal(calls[0].url.searchParams.get("domain"), "go.example");
  assert.equal(calls[1].url.searchParams.get("limit"), "5");
  assert.equal(calls[2].url.pathname, "/v2/webhooks/9/deliveries");
  assert.equal(calls[2].url.searchParams.get("state"), "failed");
});

test("analytics lists are comma-separated and booleans written out", async () => {
  const { fetch, calls } = scripted(json(200, { series: [] }));
  const { c } = client(fetch);
  await c.analytics({ group_by: ["country", "device"], link: ["spring", "go.example/x"], include_bots: true, limit: 5 });
  const q = calls[0].url.searchParams;
  assert.equal(q.get("group_by"), "country,device");
  assert.equal(q.get("link"), "spring,go.example/x");
  assert.equal(q.get("include_bots"), "true");
  assert.equal(q.get("limit"), "5");
  assert.equal(q.has("from"), false);
});

test("lists without cursors return their items", async () => {
  const { fetch, calls } = scripted(
    json(200, { tags: [{ name: "a", links: 1 }] }),
    json(200, { folders: [] }),
    json(200, { domains: [{ hostname: "go.example" }] }),
    json(200, { templates: [] }),
    json(200, { webhooks: [{ id: 1 }] }),
  );
  const { c } = client(fetch);
  assert.deepEqual(await c.listTags(), [{ name: "a", links: 1 }]);
  assert.deepEqual(await c.listFolders(), []);
  assert.deepEqual(await c.listDomains(), [{ hostname: "go.example" }]);
  assert.deepEqual(await c.listTemplates(), []);
  assert.deepEqual(await c.listWebhooks(), [{ id: 1 }]);
  assert.deepEqual(
    calls.map((x) => x.url.pathname),
    ["/v2/tags", "/v2/folders", "/v2/domains", "/v2/templates", "/v2/webhooks"],
  );
});

test("the rest of the API maps to the documented method and path", async () => {
  const { fetch, calls } = scripted(...Array.from({ length: 20 }, () => json(200, {})));
  const { c } = client(fetch);
  await c.deleteLink("x1y");
  await c.listLinks({ q: "sale" });
  await c.linkConversions("x1y", { event: "signup" });
  await c.rollbackLink("x1y", { version: 2 });
  await c.createLinkSchedule("x1y", { run_at: "2027-02-01T00:00:00Z", enabled: false });
  await c.cancelLinkSchedule("x1y", 4);
  await c.usage();
  await c.postConversion({ click_id: "c", event: "e" });
  await c.createDomain({ hostname: "go.example" });
  await c.updateDomain("go.example", {});
  await c.deleteDomain("go.example");
  await c.verifyDomain("go.example");
  await c.createTemplate({ name: "t" });
  await c.updateTemplate("t", {});
  await c.deleteTemplate("t");
  await c.createWebhook({ url: "https://hooks.example/", events: [] });
  await c.getWebhook(2);
  await c.updateWebhook(2, {});
  await c.getDelivery(2, 5);
  await c.retryDelivery(2, 5);
  const { fetch: f2, calls: more } = scripted(...Array.from({ length: 4 }, () => json(200, {})));
  const { c: c2 } = client(f2);
  await c2.createExport({ format: "csv" });
  await c2.createPatch({ filter: {}, set: {} });
  await c2.getJob(8);
  await c2.listJobs({ limit: 10 });
  assert.deepEqual(
    [...calls, ...more].map((x) => `${x.init.method} ${x.url.pathname}${x.url.search}`),
    [
      "DELETE /v2/links/x1y",
      "GET /v2/links?q=sale",
      "GET /v2/links/x1y/conversions?event=signup",
      "POST /v2/links/x1y/rollback",
      "POST /v2/links/x1y/schedules",
      "DELETE /v2/links/x1y/schedules/4",
      "GET /v2/usage",
      "POST /v2/conversions",
      "POST /v2/domains",
      "PATCH /v2/domains/go.example",
      "DELETE /v2/domains/go.example",
      "POST /v2/domains/go.example/verify",
      "POST /v2/templates",
      "PATCH /v2/templates/t",
      "DELETE /v2/templates/t",
      "POST /v2/webhooks",
      "GET /v2/webhooks/2",
      "PATCH /v2/webhooks/2",
      "GET /v2/webhooks/2/deliveries/5",
      "POST /v2/webhooks/2/deliveries/5/retry",
      "POST /v2/jobs/export",
      "POST /v2/jobs/patch",
      "GET /v2/jobs/8",
      "GET /v2/jobs?limit=10",
    ],
  );
  for (const x of [...calls, ...more]) {
    assert.equal(x.headers["idempotency-key"] === undefined, x.init.method === "GET");
  }
});

test("QR codes come back as bytes and job output as an unread response", async () => {
  const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47]);
  const { fetch, calls } = scripted(
    new Response(png, { headers: { "content-type": "image/png" } }),
    new Response("code,url\n", { headers: { "content-type": "text/csv" } }),
  );
  const { c } = client(fetch);
  assert.deepEqual(await c.linkQr("q1r", { format: "png", scale: 4 }), png);
  assert.equal(calls[0].url.search, "?format=png&scale=4");
  const out = await c.jobOutput(12);
  assert.equal(out.bodyUsed, false);
  assert.equal(await out.text(), "code,url\n");
});

test("parseRetryAfter reads seconds and HTTP dates", () => {
  const now = Date.parse("Mon, 04 Jan 2027 10:00:00 GMT");
  assert.equal(parseRetryAfter(null), undefined);
  assert.equal(parseRetryAfter("0"), 0);
  assert.equal(parseRetryAfter(" 120 "), 120_000);
  assert.equal(parseRetryAfter("Mon, 04 Jan 2027 10:00:30 GMT", now), 30_000);
  assert.equal(parseRetryAfter("Mon, 04 Jan 2027 09:00:00 GMT", now), 0);
  assert.equal(parseRetryAfter("soon"), undefined);
  assert.equal(parseRetryAfter("-5"), undefined);
  assert.equal(parseRetryAfter("1.5"), undefined);
  // The obsolete formats a recipient must still accept (RFC 9110, 5.6.7).
  assert.equal(parseRetryAfter("Monday, 04-Jan-27 10:01:00 GMT", now), 60_000);
  assert.equal(parseRetryAfter("Mon Jan  4 10:00:10 2027", now) !== undefined, true);
});

test("against a real HTTP server: retries a 429 with the same key and body", async (t) => {
  const seen = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body });
      if (seen.length === 1) {
        res.writeHead(429, { "content-type": "application/json", "retry-after": "0" });
        res.end('{"error":{"code":"resource_exhausted","message":"slow down","request_id":"r1"}}');
        return;
      }
      res.writeHead(201, { "content-type": "application/json", etag: '"1a.1"' });
      res.end(JSON.stringify({ ...LINK, ...JSON.parse(body) }));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const { port } = server.address();
  const c = new RelinkClient({ baseUrl: `http://127.0.0.1:${port}`, apiKey: KEY, workspace: "7" });
  const link = await c.createLink({ url: "https://example.com/é", tags: ["a"] });
  assert.equal(link.url, "https://example.com/é");
  assert.equal(c.etagOf(link), '"1a.1"');
  assert.equal(seen.length, 2);
  for (const s of seen) {
    assert.equal(s.method, "POST");
    assert.equal(s.url, "/v2/links");
    assert.equal(s.headers.authorization, `Bearer ${KEY}`);
    assert.equal(s.headers["relink-workspace"], "7");
    assert.equal(s.headers["content-type"], "application/json");
    assert.equal(s.body, '{"url":"https://example.com/é","tags":["a"]}');
  }
  assert.match(seen[0].headers["idempotency-key"], UUID);
  assert.equal(seen[0].headers["idempotency-key"], seen[1].headers["idempotency-key"]);
});

test("against a real HTTP server: a refused connection is retried, then thrown", async () => {
  const server = createServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  await new Promise((r) => server.close(r));
  const c = new RelinkClient({ baseUrl: `http://127.0.0.1:${port}`, apiKey: KEY, maxRetries: 2, maxRetryDelayMs: 5 });
  await assert.rejects(c.getLink("spring"), TypeError);
});
