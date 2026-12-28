# @relink/sdk

A client for the relink API v2. It has no runtime dependencies: only the platform's `fetch`, so it runs in Node 20.3+, Deno, Bun, browsers and edge runtimes. The published JavaScript is under 15 KB.

```ts
import { RelinkClient, RelinkError } from "@relink/sdk";

const relink = new RelinkClient({ baseUrl: "https://relink.example.com", apiKey: process.env.RELINK_KEY! });

const link = await relink.createLink({ url: "https://example.com/spring", tags: ["spring"] });

// Change it only if nobody else has since: a 412 precondition_failed otherwise.
await relink.updateLink(link, { enabled: false }, { ifMatch: relink.etagOf(link)! });

for await (const l of relink.iterateLinks({ tag: "spring" })) console.log(l.short_url);

try {
  await relink.getLink("missing");
} catch (e) {
  if (e instanceof RelinkError && e.code === "not_found") console.log("no such link", e.requestId);
}
```

- **Retries.** A 429, a 503 and a key still in use are retried up to `maxRetries` (3) times. The client waits as `Retry-After` says, or backs off with jitter when there is none. A failed connection or an attempt over `timeoutMs` is retried as well, but only when it is safe.
- **Idempotency.** Every write sends a fresh `Idempotency-Key` and keeps it across its retries, so a retried write is applied once. Pass `idempotencyKey` to use your own. Imports send none and are not retried.
- **Cancellation.** Pass `signal` to any call. It cancels the request and any wait before a retry.

Build with `npm run build`, check the size budget with `npm run size`, and test with `npm test`.
