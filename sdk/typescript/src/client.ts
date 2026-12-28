// The relink API v2 client. Uses only the platform's fetch, AbortSignal,
// crypto.randomUUID and URL, so it runs unchanged in Node 20+, Deno, Bun,
// browsers and edge runtimes, with no runtime dependencies.

import type {
  Analytics,
  AnalyticsGranularity,
  AnalyticsGroupByItem,
  Conversion,
  ConversionStats,
  CreateDomain,
  CreateExport,
  CreateLink,
  CreatePatch,
  CreateSchedule,
  CreateTemplate,
  CreateWebhook,
  Delivery,
  DeliveryDetail,
  DeliveryList,
  DeliveryState,
  Device,
  Domain,
  ErrorCode,
  FolderList,
  Job,
  JobList,
  LabelCount,
  Link,
  LinkList,
  PatchDomain,
  PatchLink,
  PatchTemplate,
  PatchWebhook,
  PostConversion,
  Rollback,
  Schedule,
  ScheduleList,
  Stats,
  TagList,
  Template,
  Usage,
  Version,
  VersionList,
  Webhook,
} from "./models.js";

/** The subset of the platform's fetch the client calls. */
export type Fetch = (input: string, init: RequestInit) => Promise<Response>;

export interface ClientOptions {
  /** Where relink is served, such as `https://relink.example.com`. */
  baseUrl: string;
  /** An API key, `rlk_` followed by 64 hex characters. */
  apiKey: string;
  /** Sent as `Relink-Workspace`; an API key acts only in its own workspace. */
  workspace?: string;
  /** Retries after a 429, a 503, a key still in use or a failed connection. Default 3. */
  maxRetries?: number;
  /**
   * The longest wait before a retry, in milliseconds. A `Retry-After` longer
   * than this is not waited out: the error is thrown with its `retryAfterMs`.
   * Default 30 000.
   */
  maxRetryDelayMs?: number;
  /** Each attempt's time limit in milliseconds; 0 for none. Default 30 000. */
  timeoutMs?: number;
  /** Replaces the global fetch, for tests or a custom agent. */
  fetch?: Fetch;
  /** @internal Replaces the wait between retries, for tests. */
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

/** Options every call takes. */
export interface CallOptions {
  /** Cancels the call, including any wait before a retry. */
  signal?: AbortSignal;
}

/** Options of a write. */
export interface WriteOptions extends CallOptions {
  /**
   * The request's `Idempotency-Key`. By default every write gets a fresh
   * random key, kept across its own retries, so a retry after a lost answer
   * is answered from the server's stored copy instead of applied twice.
   */
  idempotencyKey?: string;
}

/** Options of a change or deletion of a resource that carries an ETag. */
export interface ConditionalOptions extends WriteOptions {
  /**
   * Apply only if the resource still has this ETag (from `etagOf`), or `*`;
   * otherwise the call fails with `precondition_failed` and nothing changes.
   */
  ifMatch?: string;
}

/** A link: its code on the default domain, or code and custom domain. */
export type LinkRef = string | { code: string; domain?: string | null };

export interface ListLinksParams {
  /** Page size, 1 to 100. */
  limit?: number;
  cursor?: string;
  tag?: string;
  folder?: string;
  /** Matches the code or destination URL. */
  q?: string;
}

export interface PageParams {
  limit?: number;
  cursor?: string;
}

export interface AnalyticsParams {
  from?: string;
  to?: string;
  granularity?: AnalyticsGranularity;
  group_by?: AnalyticsGroupByItem[];
  /** Each a code (default domain) or hostname/code. */
  link?: string[];
  country?: string[];
  device?: Device[];
  referrer?: string[];
  limit?: number;
  compare?: "previous" | "year";
  include_bots?: boolean;
}

export interface QrParams {
  format?: "svg" | "png";
  ec?: "L" | "M" | "Q" | "H";
  border?: number;
  scale?: number;
  dark?: string;
  light?: string;
}

/** An error answer from relink, or a non-JSON one from something in front of it. */
export class RelinkError extends Error {
  override readonly name = "RelinkError";
  constructor(
    /** HTTP status. */
    readonly status: number,
    /** The API's error code; unknown codes from a newer server pass through. */
    readonly code: ErrorCode | (string & {}),
    message: string,
    /** The request ID, for the server log; empty when there was none. */
    readonly requestId: string,
    /** The wait `Retry-After` asked for, in milliseconds. */
    readonly retryAfterMs: number | undefined,
  ) {
    super(message);
  }
}

type Query = Record<string, string | number | boolean | string[] | undefined>;

interface Req {
  method: "GET" | "POST" | "PATCH" | "DELETE";
  path: string;
  query?: Query | undefined;
  body?: unknown;
  /** A raw body (imports) and its type; such a request carries no key. */
  raw?: { body: BodyInit; type: string };
  opts?: (CallOptions & Partial<ConditionalOptions>) | undefined;
}

// Codes for error answers whose body is not the API's JSON, such as a proxy's page.
const STATUS_CODES: Record<number, ErrorCode> = {
  400: "invalid_argument",
  401: "unauthenticated",
  403: "permission_denied",
  404: "not_found",
  405: "method_not_allowed",
  409: "already_exists",
  412: "precondition_failed",
  413: "payload_too_large",
  415: "unsupported_media_type",
  429: "resource_exhausted",
  502: "bad_gateway",
  503: "unavailable",
  504: "gateway_timeout",
};

/**
 * `Retry-After` as milliseconds from `now`: delay-seconds or an HTTP date
 * (RFC 9110, 10.2.3). Undefined when absent or unreadable.
 */
export function parseRetryAfter(value: string | null, now = Date.now()): number | undefined {
  if (value === null) return undefined;
  const v = value.trim();
  if (/^\d+$/.test(v)) return Number(v) * 1000;
  // Every HTTP date format names its weekday; Date.parse alone takes "-5".
  const at = /[a-z]/i.test(v) ? Date.parse(v) : NaN;
  return Number.isNaN(at) ? undefined : Math.max(0, at - now);
}

const sleep = (ms: number, signal?: AbortSignal): Promise<void> =>
  new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const done = () => {
      signal?.removeEventListener("abort", stop);
      resolve();
    };
    const t = setTimeout(done, ms);
    const stop = () => {
      clearTimeout(t);
      reject(signal?.reason);
    };
    signal?.addEventListener("abort", stop, { once: true });
  });

const enc = encodeURIComponent;

/** The relink API v2. Each method is one request (with retries); `iterate*` follow cursors. */
export class RelinkClient {
  readonly #base: string;
  readonly #auth: string;
  readonly #workspace: string | undefined;
  readonly #maxRetries: number;
  readonly #maxDelay: number;
  readonly #timeout: number;
  readonly #fetch: Fetch;
  readonly #sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly #etags = new WeakMap<object, string>();

  constructor(o: ClientOptions) {
    this.#base = o.baseUrl.replace(/\/+$/, "") + "/v2";
    this.#auth = `Bearer ${o.apiKey}`;
    this.#workspace = o.workspace;
    this.#maxRetries = o.maxRetries ?? 3;
    this.#maxDelay = o.maxRetryDelayMs ?? 30_000;
    this.#timeout = o.timeoutMs ?? 30_000;
    this.#fetch = o.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.#sleep = o.sleep ?? sleep;
  }

  /** The ETag a link, domain, template or webhook was returned with, for `ifMatch`. */
  etagOf(resource: object): string | undefined {
    return this.#etags.get(resource);
  }

  // Links.

  createLink(body: CreateLink, o?: WriteOptions): Promise<Link> {
    return this.#json({ method: "POST", path: "/links", body, opts: o });
  }
  getLink(link: LinkRef, o?: CallOptions): Promise<Link> {
    return this.#json(this.#link("GET", link, "", o));
  }
  updateLink(link: LinkRef, body: PatchLink, o?: ConditionalOptions): Promise<Link> {
    return this.#json({ ...this.#link("PATCH", link, "", o), body });
  }
  async deleteLink(link: LinkRef, o?: ConditionalOptions): Promise<void> {
    await this.#json(this.#link("DELETE", link, "", o));
  }
  listLinks(p: ListLinksParams = {}, o?: CallOptions): Promise<LinkList> {
    return this.#json({ method: "GET", path: "/links", query: { ...p }, opts: o });
  }
  iterateLinks(p: ListLinksParams = {}, o?: CallOptions): AsyncIterableIterator<Link> {
    return this.#pages(p, (q) => this.listLinks(q, o), (r) => r.links);
  }
  async listTags(o?: CallOptions): Promise<LabelCount[]> {
    return (await this.#json<TagList>({ method: "GET", path: "/tags", opts: o })).tags;
  }
  async listFolders(o?: CallOptions): Promise<LabelCount[]> {
    return (await this.#json<FolderList>({ method: "GET", path: "/folders", opts: o })).folders;
  }
  linkStats(link: LinkRef, p: { from?: string; to?: string } = {}, o?: CallOptions): Promise<Stats> {
    return this.#json({ ...this.#link("GET", link, "/stats", o), query: this.#linkQuery(link, p) });
  }
  linkConversions(
    link: LinkRef,
    p: { from?: string; to?: string; event?: string } = {},
    o?: CallOptions,
  ): Promise<ConversionStats> {
    return this.#json({ ...this.#link("GET", link, "/conversions", o), query: this.#linkQuery(link, p) });
  }
  /** The link's QR code as SVG or PNG bytes. */
  async linkQr(link: LinkRef, p: QrParams = {}, o?: CallOptions): Promise<Uint8Array> {
    const res = await this.#send({ ...this.#link("GET", link, "/qr", o), query: this.#linkQuery(link, p) });
    return new Uint8Array(await res.arrayBuffer());
  }
  listLinkVersions(link: LinkRef, p: PageParams = {}, o?: CallOptions): Promise<VersionList> {
    return this.#json({ ...this.#link("GET", link, "/versions", o), query: this.#linkQuery(link, p) });
  }
  iterateLinkVersions(link: LinkRef, p: PageParams = {}, o?: CallOptions): AsyncIterableIterator<Version> {
    return this.#pages(p, (q) => this.listLinkVersions(link, q, o), (r) => r.versions);
  }
  rollbackLink(link: LinkRef, body: Rollback, o?: WriteOptions): Promise<Link> {
    return this.#json({ ...this.#link("POST", link, "/rollback", o), body });
  }
  listLinkSchedules(link: LinkRef, p: PageParams = {}, o?: CallOptions): Promise<ScheduleList> {
    return this.#json({ ...this.#link("GET", link, "/schedules", o), query: this.#linkQuery(link, p) });
  }
  iterateLinkSchedules(link: LinkRef, p: PageParams = {}, o?: CallOptions): AsyncIterableIterator<Schedule> {
    return this.#pages(p, (q) => this.listLinkSchedules(link, q, o), (r) => r.schedules);
  }
  createLinkSchedule(link: LinkRef, body: CreateSchedule, o?: WriteOptions): Promise<Schedule> {
    return this.#json({ ...this.#link("POST", link, "/schedules", o), body });
  }
  cancelLinkSchedule(link: LinkRef, id: number, o?: WriteOptions): Promise<Schedule> {
    return this.#json(this.#link("DELETE", link, `/schedules/${id}`, o));
  }

  // Statistics and conversions.

  analytics(p: AnalyticsParams = {}, o?: CallOptions): Promise<Analytics> {
    return this.#json({ method: "GET", path: "/analytics", query: { ...p }, opts: o });
  }
  usage(o?: CallOptions): Promise<Usage> {
    return this.#json({ method: "GET", path: "/usage", opts: o });
  }
  /** Records a conversion; the same click and event again answers the first one. */
  postConversion(body: PostConversion, o?: WriteOptions): Promise<Conversion> {
    return this.#json({ method: "POST", path: "/conversions", body, opts: o });
  }

  // Domains.

  createDomain(body: CreateDomain, o?: WriteOptions): Promise<Domain> {
    return this.#json({ method: "POST", path: "/domains", body, opts: o });
  }
  async listDomains(o?: CallOptions): Promise<Domain[]> {
    return (await this.#json<{ domains: Domain[] }>({ method: "GET", path: "/domains", opts: o })).domains;
  }
  getDomain(hostname: string, o?: CallOptions): Promise<Domain> {
    return this.#json({ method: "GET", path: `/domains/${enc(hostname)}`, opts: o });
  }
  updateDomain(hostname: string, body: PatchDomain, o?: ConditionalOptions): Promise<Domain> {
    return this.#json({ method: "PATCH", path: `/domains/${enc(hostname)}`, body, opts: o });
  }
  async deleteDomain(hostname: string, o?: ConditionalOptions): Promise<void> {
    await this.#json({ method: "DELETE", path: `/domains/${enc(hostname)}`, opts: o });
  }
  verifyDomain(hostname: string, o?: WriteOptions): Promise<Domain> {
    return this.#json({ method: "POST", path: `/domains/${enc(hostname)}/verify`, opts: o });
  }

  // Templates.

  createTemplate(body: CreateTemplate, o?: WriteOptions): Promise<Template> {
    return this.#json({ method: "POST", path: "/templates", body, opts: o });
  }
  async listTemplates(o?: CallOptions): Promise<Template[]> {
    return (await this.#json<{ templates: Template[] }>({ method: "GET", path: "/templates", opts: o })).templates;
  }
  getTemplate(name: string, o?: CallOptions): Promise<Template> {
    return this.#json({ method: "GET", path: `/templates/${enc(name)}`, opts: o });
  }
  updateTemplate(name: string, body: PatchTemplate, o?: ConditionalOptions): Promise<Template> {
    return this.#json({ method: "PATCH", path: `/templates/${enc(name)}`, body, opts: o });
  }
  async deleteTemplate(name: string, o?: ConditionalOptions): Promise<void> {
    await this.#json({ method: "DELETE", path: `/templates/${enc(name)}`, opts: o });
  }

  // Webhooks.

  createWebhook(body: CreateWebhook, o?: WriteOptions): Promise<Webhook> {
    return this.#json({ method: "POST", path: "/webhooks", body, opts: o });
  }
  async listWebhooks(o?: CallOptions): Promise<Webhook[]> {
    return (await this.#json<{ webhooks: Webhook[] }>({ method: "GET", path: "/webhooks", opts: o })).webhooks;
  }
  getWebhook(id: number, o?: CallOptions): Promise<Webhook> {
    return this.#json({ method: "GET", path: `/webhooks/${id}`, opts: o });
  }
  updateWebhook(id: number, body: PatchWebhook, o?: ConditionalOptions): Promise<Webhook> {
    return this.#json({ method: "PATCH", path: `/webhooks/${id}`, body, opts: o });
  }
  async deleteWebhook(id: number, o?: ConditionalOptions): Promise<void> {
    await this.#json({ method: "DELETE", path: `/webhooks/${id}`, opts: o });
  }
  listDeliveries(
    id: number,
    p: PageParams & { state?: DeliveryState } = {},
    o?: CallOptions,
  ): Promise<DeliveryList> {
    return this.#json({ method: "GET", path: `/webhooks/${id}/deliveries`, query: { ...p }, opts: o });
  }
  iterateDeliveries(
    id: number,
    p: PageParams & { state?: DeliveryState } = {},
    o?: CallOptions,
  ): AsyncIterableIterator<Delivery> {
    return this.#pages(p, (q) => this.listDeliveries(id, q, o), (r) => r.deliveries);
  }
  getDelivery(id: number, delivery: number, o?: CallOptions): Promise<DeliveryDetail> {
    return this.#json({ method: "GET", path: `/webhooks/${id}/deliveries/${delivery}`, opts: o });
  }
  retryDelivery(id: number, delivery: number, o?: WriteOptions): Promise<Delivery> {
    return this.#json({ method: "POST", path: `/webhooks/${id}/deliveries/${delivery}/retry`, opts: o });
  }

  // Jobs: imports, exports and bulk changes.

  /**
   * Starts an import of CSV or NDJSON. The server refuses idempotency keys
   * for imports, so none is sent and the upload is not retried; list jobs
   * before starting another.
   */
  createImport(body: BodyInit, format: "csv" | "ndjson", o?: CallOptions): Promise<Job> {
    const type = format === "csv" ? "text/csv" : "application/x-ndjson";
    return this.#json({ method: "POST", path: "/jobs/import", raw: { body, type }, opts: o });
  }
  createExport(body: CreateExport, o?: WriteOptions): Promise<Job> {
    return this.#json({ method: "POST", path: "/jobs/export", body, opts: o });
  }
  createPatch(body: CreatePatch, o?: WriteOptions): Promise<Job> {
    return this.#json({ method: "POST", path: "/jobs/patch", body, opts: o });
  }
  listJobs(p: PageParams = {}, o?: CallOptions): Promise<JobList> {
    return this.#json({ method: "GET", path: "/jobs", query: { ...p }, opts: o });
  }
  iterateJobs(p: PageParams = {}, o?: CallOptions): AsyncIterableIterator<Job> {
    return this.#pages(p, (q) => this.listJobs(q, o), (r) => r.jobs);
  }
  getJob(id: number, o?: CallOptions): Promise<Job> {
    return this.#json({ method: "GET", path: `/jobs/${id}`, opts: o });
  }
  cancelJob(id: number, o?: WriteOptions): Promise<Job> {
    return this.#json({ method: "POST", path: `/jobs/${id}/cancel`, opts: o });
  }
  /** A finished job's output, unread, so a large export can be streamed from `body`. */
  jobOutput(id: number, o?: CallOptions): Promise<Response> {
    return this.#send({ method: "GET", path: `/jobs/${id}/output`, opts: o });
  }

  // The machinery.

  #link(method: Req["method"], link: LinkRef, rest: string, opts: Req["opts"]): Req {
    const code = typeof link === "string" ? link : link.code;
    return { method, path: `/links/${enc(code)}${rest}`, query: this.#linkQuery(link, {}), opts };
  }

  #linkQuery(link: LinkRef, q: object): Query {
    const domain = typeof link === "string" ? undefined : (link.domain ?? undefined);
    return { ...(q as Query), domain };
  }

  async *#pages<P extends PageParams, R extends { next_cursor: string | null }, T>(
    p: P,
    page: (q: P) => Promise<R>,
    items: (r: R) => T[],
  ): AsyncIterableIterator<T> {
    let q = p;
    for (;;) {
      const r = await page(q);
      yield* items(r);
      if (r.next_cursor === null) return;
      q = { ...q, cursor: r.next_cursor };
    }
  }

  async #json<T>(req: Req): Promise<T> {
    const res = await this.#send(req);
    if (res.status === 204) return undefined as T;
    const value = (await res.json()) as T;
    const etag = res.headers.get("etag");
    if (etag !== null && typeof value === "object" && value !== null) this.#etags.set(value, etag);
    return value;
  }

  async #send(req: Req): Promise<Response> {
    const url = new URL(this.#base + req.path);
    for (const [k, v] of Object.entries(req.query ?? {})) {
      if (v !== undefined) url.searchParams.set(k, Array.isArray(v) ? v.join(",") : String(v));
    }
    const headers: Record<string, string> = { authorization: this.#auth, accept: "application/json" };
    if (this.#workspace !== undefined) headers["relink-workspace"] = this.#workspace;
    const o = req.opts ?? {};
    let body: BodyInit | undefined;
    if (req.raw) {
      headers["content-type"] = req.raw.type;
      body = req.raw.body;
    } else {
      if (req.body !== undefined) {
        headers["content-type"] = "application/json";
        body = JSON.stringify(req.body);
      }
      if (req.method !== "GET") headers["idempotency-key"] = o.idempotencyKey ?? crypto.randomUUID();
    }
    if (o.ifMatch !== undefined) headers["if-match"] = o.ifMatch;
    // Safe to send again: a read, or a write the server answers once per key.
    const retryable = req.method === "GET" || headers["idempotency-key"] !== undefined;

    for (let attempt = 0; ; attempt++) {
      const signals = [o.signal, this.#timeout > 0 ? AbortSignal.timeout(this.#timeout) : undefined];
      const init: RequestInit = { method: req.method, headers, signal: AbortSignal.any(signals.filter((s) => s !== undefined)) };
      if (body !== undefined) init.body = body;
      let res: Response;
      try {
        res = await this.#fetch(url.toString(), init);
      } catch (e) {
        if (o.signal?.aborted || !retryable || attempt >= this.#maxRetries) throw e;
        await this.#sleep(this.#backoff(attempt), o.signal);
        continue;
      }
      if (res.ok) return res;
      const err = await this.#error(res);
      const again =
        res.status === 429 || res.status === 503 || err.code === "idempotency_in_progress";
      const wait = err.retryAfterMs ?? this.#backoff(attempt);
      if (!again || !retryable || attempt >= this.#maxRetries || wait > this.#maxDelay) throw err;
      await this.#sleep(wait, o.signal);
    }
  }

  // Exponential with full jitter: 0 to 250 ms, then 0 to 500 ms, and so on.
  #backoff(attempt: number): number {
    return Math.random() * Math.min(this.#maxDelay, 250 * 2 ** attempt);
  }

  async #error(res: Response): Promise<RelinkError> {
    const retryAfter = parseRetryAfter(res.headers.get("retry-after"));
    const text = await res.text().catch(() => "");
    let detail: { code?: unknown; message?: unknown; request_id?: unknown } | undefined;
    try {
      detail = (JSON.parse(text) as { error?: typeof detail }).error;
    } catch {
      // Not the API's JSON: a proxy or load balancer answered.
    }
    if (typeof detail?.code === "string") {
      return new RelinkError(
        res.status,
        detail.code,
        String(detail.message ?? ""),
        String(detail.request_id ?? ""),
        retryAfter,
      );
    }
    const code = STATUS_CODES[res.status] ?? (res.status >= 500 ? "internal" : "invalid_argument");
    return new RelinkError(res.status, code, text.slice(0, 200) || `HTTP ${res.status}`, "", retryAfter);
  }
}
