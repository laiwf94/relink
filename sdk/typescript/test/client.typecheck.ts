// Compile-time checks of the client's public types: `tsc -p sdk/typescript`
// fails if a call the API accepts stops type-checking, or one it rejects
// starts to. Nothing here runs.
import { RelinkClient, RelinkError, type LinkRef } from "../src/index";
import type { Link } from "../src/models";

export async function usage(c: RelinkClient): Promise<void> {
  const link: Link = await c.createLink({ url: "https://example.com/" }, { idempotencyKey: "k1" });
  // A link value names itself, domain included.
  const ref: LinkRef = link;
  const etag = c.etagOf(link);
  await c.updateLink(ref, { enabled: false }, etag === undefined ? {} : { ifMatch: etag });
  for await (const l of c.iterateLinks({ tag: "spring", limit: 50 })) {
    const code: string = l.code;
    void code;
  }
  await c.analytics({ group_by: ["country"], include_bots: true, compare: "year" });

  // @ts-expect-error: group_by takes only the documented dimensions.
  await c.analytics({ group_by: ["city"] });
  // @ts-expect-error: reads take no idempotency key.
  await c.getLink("spring", { idempotencyKey: "k" });
  // @ts-expect-error: a create takes no If-Match.
  await c.createDomain({ hostname: "go.example" }, { ifMatch: "*" });
  // @ts-expect-error: unknown fields of a body are refused.
  await c.createLink({ url: "https://example.com/", colour: "red" });

  try {
    await c.getLink("spring");
  } catch (e) {
    if (e instanceof RelinkError) {
      // Known codes narrow; unknown ones from a newer server are still strings.
      if (e.code === "precondition_failed" || e.code === "idempotency_key_reused") return;
      const s: string = e.code;
      const ms: number | undefined = e.retryAfterMs;
      void s, ms;
    }
  }
}
