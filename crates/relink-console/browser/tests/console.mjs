// What every browser test shares: a signed-in page, the list of pages,
// and the accessibility check.
import { test as base, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

/** The demo's fixed session (examples/console_demo.rs). */
export const SESSION = "rls_good";

/** Every page of the console the seeded workspace has, by name. */
export const PAGES = {
  "sign-in": "/console/signin",
  overview: "/console/",
  links: "/console/links",
  "links, searched": "/console/links?q=example&tag=campaign",
  "new link": "/console/links/new",
  link: "/console/links/split",
  "link on a custom domain": "/console/links/hello?domain=go.example.org",
  rules: "/console/links/launch/rules",
  analytics: "/console/analytics",
  "analytics, compared": "/console/analytics?from=2026-12-01&to=2026-12-14&compare=previous",
  "analytics of a link": "/console/analytics?link=launch",
  jobs: "/console/jobs",
  "failed job": "/console/jobs/2",
  "running job": "/console/jobs/3",
  domains: "/console/domains",
  members: "/console/members",
  keys: "/console/keys",
  "device sign-in": "/console/device",
  "device sign-in request": "/console/device?code=BCDF-GHJK",
  webhooks: "/console/webhooks",
  webhook: "/console/webhooks/1",
  "failed delivery": "/console/webhooks/1/deliveries/2",
  audit: "/console/audit",
  "not found": "/console/nowhere",
};

/** The WCAG 2.0, 2.1 and 2.2 A and AA rules axe has. */
export const WCAG_AA = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"];

/**
 * Fails with every WCAG A and AA violation axe finds on the page, each
 * with the elements it found it on.
 */
export async function expectAccessible(page) {
  const { violations } = await new AxeBuilder({ page }).withTags(WCAG_AA).analyze();
  const found = violations.map(
    (v) => `${v.id} (${v.impact}): ${v.help}\n` + v.nodes.map((n) => `    ${n.target.join(" ")}`).join("\n"),
  );
  expect(found, `axe violations on ${page.url()}`).toEqual([]);
}

/**
 * A page whose context carries the session cookie, failing the test on
 * any console error, content security policy violation or failed request:
 * the console runs no script and loads nothing from elsewhere, so a page
 * that tries is a bug.
 */
export const test = base.extend({
  signedIn: [true, { option: true }],
  page: async ({ page, context, baseURL, signedIn }, use) => {
    if (signedIn) {
      await context.addCookies([{ name: "relink_session", value: SESSION, url: `${baseURL}/console/` }]);
    }
    const problems = [];
    // A page the console answers with an error status (404, or 400 for a
    // form it refuses) is logged by the browser as a failed load; that is
    // the page working, not a resource it could not load.
    const documents = new Set();
    page.on("response", (r) => {
      if (r.request().isNavigationRequest()) documents.add(r.url());
    });
    page.on("console", (m) => {
      if (m.type() !== "error") return;
      if (m.text().startsWith("Failed to load resource") && documents.has(m.location().url)) return;
      problems.push(`console: ${m.text()}`);
    });
    page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
    page.on("requestfailed", (r) => {
      // A download the test does not save is aborted on purpose.
      if (!r.url().includes("/download") && !r.url().includes("/qr")) {
        problems.push(`request failed: ${r.url()} ${r.failure()?.errorText}`);
      }
    });
    await use(page);
    expect(problems, "the page logged errors").toEqual([]);
  },
});

export { expect };
