// Compile-time checks of the generated models: `tsc -p sdk/typescript`
// fails if a value the API accepts or returns stops type-checking, or if one
// it rejects starts to.
import type { Condition, Error, Link, PatchLink } from "../src/models";

const link: Link = {
  code: "spring",
  domain: null,
  short_url: "https://rl.ink/spring",
  destinations: [{ url: "https://example.com/a", weight: 100, healthy: null }],
  redirect_type: 302,
  expires_at: null,
  max_clicks: null,
  geo: { mode: "deny", countries: ["KP"] },
  fallback_url: null,
  enabled: true,
  health_check: false,
  health_checked_at: null,
  rules: [
    {
      if: { all: [{ country: ["US"] }, { not: { device: ["bot"] } }] },
      url: "https://example.com/us",
    },
  ],
  app: null,
  protection: { password: true, max_attempts: 5 },
  conversion_window_days: null,
  optimize_conversions: false,
  tags: [],
  folder: null,
  takedown: null,
  probation_until: null,
  version: 1,
  created_at: "2027-01-04T09:00:00Z",
  updated_at: "2027-01-04T09:00:00Z",
};

// PATCH bodies: a property left out is left alone, null removes.
const patches: PatchLink[] = [{}, { geo: null }, { tags: ["a"], rules: null }];

const conditions: Condition[] = [
  { query: { name: "ref", values: ["mail"] } },
  { time: { days: ["mon", "fri"], utc_offset_minutes: 60 } },
  // @ts-expect-error: no such visitor attribute
  { planet: ["mars"] },
  // @ts-expect-error: not a device
  { device: ["toaster"] },
];

const error: Error = {
  error: { code: "not_found", message: "no such link", request_id: "r1" },
};
// @ts-expect-error: not an error code
const unknownCode: Error = { error: { code: "nope", message: "m", request_id: "r" } };
// @ts-expect-error: redirect types are 301, 302, 307 and 308
const badRedirect: Link["redirect_type"] = 303;
// @ts-expect-error: undefined is not "left out" with exactOptionalPropertyTypes
const undefinedGeo: PatchLink = { geo: undefined };

export { link, patches, conditions, error, unknownCode, badRedirect, undefinedGeo };
