// The console's forms driven in a browser, as a person uses them: each
// change round-trips through the server and the page after it passes axe.
import { test, expect, expectAccessible } from "./console.mjs";

test("search narrows the link list and keeps the filters", async ({ page }) => {
  await page.goto("/console/links");
  await page.getByLabel("Search", { exact: true }).fill("PRICING");
  await page.getByRole("button", { name: "Search" }).click();
  await expect(page).toHaveURL(/q=PRICING/);
  const table = page.getByRole("table");
  await expect(table.getByRole("link", { name: /pricing/ })).toBeVisible();
  await expect(table.getByRole("link", { name: /launch/ })).toHaveCount(0);
  await expect(page.getByLabel("Search", { exact: true })).toHaveValue("PRICING");
  await expectAccessible(page);
});

test("a link is created, then edited, and a stale form is refused", async ({ page, context }) => {
  await page.goto("/console/links/new");
  await page.getByLabel("Code").fill("browser-made");
  await page.getByLabel("Destinations", { exact: true }).fill("https://example.com/made-in-a-browser");
  await page.getByLabel("Tags").fill("e2e, browser");
  await page.getByRole("button", { name: "Create link" }).click();
  await expect(page).toHaveURL(/\/console\/links\/browser-made/);
  await expect(page.getByRole("heading", { level: 1 })).toContainText("browser-made");
  await expectAccessible(page);

  // A second tab opens the same version of the link.
  const stale = await context.newPage();
  await stale.goto(page.url());

  await page.getByLabel("Destinations", { exact: true }).fill("https://example.com/a 1\nhttps://example.com/b 3");
  await page.getByLabel("Click limit").fill("500");
  await page.getByRole("button", { name: /^Save/ }).click();
  await expect(page.getByRole("status")).toBeVisible();
  await expect(page.getByLabel("Destinations", { exact: true })).toHaveValue(/https:\/\/example.com\/b 3/);
  await expect(page.getByLabel("Click limit")).toHaveValue("500");

  // The other tab's form is a version behind and does not undo the change.
  await stale.getByLabel("Click limit").fill("9");
  await stale.getByRole("button", { name: /^Save/ }).click();
  await expect(stale.locator(".error")).toContainText("changed since you opened it");
  await expectAccessible(stale);
  await page.reload();
  await expect(page.getByLabel("Click limit")).toHaveValue("500");
  await stale.close();
});

test("the server's refusal is shown next to the form, which keeps what was typed", async ({ page }) => {
  await page.goto("/console/links/new");
  await page.getByLabel("Destinations", { exact: true }).fill("http://insecure.example.com/");
  await page.getByRole("button", { name: "Create link" }).click();
  await expect(page.locator(".error")).toContainText("must be an https URL");
  await expect(page.getByLabel("Destinations", { exact: true })).toHaveValue("http://insecure.example.com/");
  await expectAccessible(page);
});

test("QR codes download as SVG and PNG", async ({ page }) => {
  await page.goto("/console/links/launch");
  await expect(page.getByRole("img", { name: /QR code for/ })).toBeVisible();
  for (const [format, type, magic] of [
    ["svg", "image/svg+xml", "<svg"],
    ["png", "image/png", "\x89PNG"],
  ]) {
    await page.goto("/console/links/launch");
    await page.getByLabel("Format", { exact: true }).selectOption(format);
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: /Download/ }).click(),
    ]);
    expect(download.suggestedFilename()).toMatch(new RegExp(`\\.${format}$`));
    const r = await page.request.get(download.url());
    expect(r.status()).toBe(200);
    expect(r.headers()["content-type"]).toBe(type);
    expect((await r.body()).toString("latin1")).toContain(magic);
  }
});

test("the dashboard redraws for a chosen period with a comparison", async ({ page }) => {
  await page.goto("/console/analytics");
  await page.getByLabel("From", { exact: true }).fill("2026-11-01");
  await page.getByLabel("To", { exact: true }).fill("2026-11-07");
  await page.getByLabel("Compare with").selectOption({ index: 1 });
  await page.getByRole("button", { name: "Show" }).click();
  await expect(page).toHaveURL(/from=2026-11-01.*to=2026-11-07/);
  // A chart for each breakdown, each with its numbers in a table.
  const charts = page.locator("svg.chart");
  expect(await charts.count()).toBeGreaterThanOrEqual(4);
  for (const svg of await charts.all()) {
    await expect(svg).toHaveAttribute("role", "img");
  }
  await expect(page.locator("svg.chart .prev").first()).toBeAttached();
  await expect(page.getByRole("table").first()).toBeVisible();
  await expectAccessible(page);
});

test("an invitation link is shown once", async ({ page }) => {
  await page.goto("/console/members");
  await page.getByLabel("Email address or member name").fill("grace@example.com");
  await page.getByLabel("Role", { exact: true }).selectOption("viewer");
  await page.getByRole("button", { name: "Invite", exact: true }).click();
  const url = page.getByLabel("Invitation link");
  await expect(url).toHaveValue(/\/console\/invites\/rli_/);
  await expectAccessible(page);
  await page.goto("/console/members");
  await expect(page.getByLabel("Invitation link")).toHaveCount(0);
  await expect(page.getByRole("cell", { name: "grace@example.com" })).toBeVisible();
});

test("an API key's secret is shown once, and the key can be revoked", async ({ page }) => {
  await page.goto("/console/keys");
  await page.getByLabel("Name").fill("browser key");
  await page.getByRole("checkbox", { name: /links:read/ }).check();
  await page.getByRole("button", { name: "Create key" }).click();
  await expect(page.getByLabel("API key")).toHaveValue(/\S{16,}/);
  await expectAccessible(page);
  await page.goto("/console/keys");
  await expect(page.getByLabel("API key")).toHaveCount(0);
  const row = page.getByRole("row", { name: /browser key/ });
  await expect(row).toBeVisible();
  await row.getByRole("button", { name: /Revoke/ }).click();
  await expect(page.getByRole("row", { name: /browser key/ })).toHaveCount(0);
});

test("a domain is added with the record to publish, and deleted", async ({ page }) => {
  await page.goto("/console/domains");
  await page.getByLabel("Hostname").fill("short.example.com");
  await page.getByRole("button", { name: "Add domain" }).click();
  await expect(page.getByText("_relink-challenge.short.example.com").first()).toBeVisible();
  await expectAccessible(page);
  await page.getByRole("button", { name: "Delete short.example.com" }).click();
  await expect(page.getByText("_relink-challenge.short.example.com")).toHaveCount(0);
});

test("a webhook's signing secret is shown once, and its failed delivery retried", async ({ page }) => {
  await page.goto("/console/webhooks");
  await page.getByLabel("URL").fill("https://hooks.example.com/from-browser");
  await page.getByRole("checkbox", { name: /link\.created/ }).check();
  await page.getByRole("button", { name: "Register endpoint" }).click();
  await expect(page.getByLabel("Signing secret")).toHaveValue(/^whsec_/);
  await expectAccessible(page);

  await page.goto("/console/webhooks/1/deliveries/2");
  await page.getByRole("button", { name: /Retry/ }).click();
  await expect(page.getByRole("status")).toBeVisible();
  await expectAccessible(page);
});

test("an export is queued, and an import streams the chosen file", async ({ page }) => {
  await page.goto("/console/jobs");
  await page.getByLabel("Format").first().selectOption("ndjson");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  await expect(page).toHaveURL(/\/console\/jobs\/\d+/);
  await expect(page.getByRole("heading", { level: 2 })).toContainText("xport");
  await expectAccessible(page);

  await page.goto("/console/jobs");
  await page.getByLabel("File").setInputFiles({
    name: "links.csv",
    mimeType: "text/csv",
    buffer: Buffer.from("code,url\none,https://example.com/1\ntwo,https://example.com/2\n"),
  });
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await expect(page).toHaveURL(/\/console\/jobs\/\d+/);
  await expect(page.locator("main")).toContainText("2");
  await expectAccessible(page);
});

test("a running job is cancelled", async ({ page }) => {
  await page.goto("/console/jobs/3");
  await page.getByRole("button", { name: "Cancel the job" }).click();
  await expect(page.locator("main")).toContainText(/cancel/i);
  await expectAccessible(page);
});

test("the audit log narrows by action", async ({ page }) => {
  await page.goto("/console/audit?action=link");
  await expect(page.getByRole("cell", { name: "link.create" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "domain.create" })).toHaveCount(0);
  await expectAccessible(page);
});

test("a device sign-in is found by its code and approved once", async ({ page }) => {
  await page.goto("/console/device");
  await page.getByLabel("Code").fill("bcdf ghjk");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page).toHaveURL(/code=bcdf/);
  await expect(page.getByText("relink-cli", { exact: true }).first()).toBeVisible();
  await page.getByLabel("Workspace").selectOption({ label: "analytical-engines (editor)" });
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByRole("status")).toContainText("for the workspace analytical-engines");
  await expectAccessible(page);
  await page.goto("/console/device?code=BCDF-GHJK");
  await expect(page.getByRole("alert")).toContainText("no sign-in request is waiting");
});

test("switching workspace changes what every page is about", async ({ page }) => {
  await page.goto("/console/");
  await page.getByRole("button", { name: "Switch to analytical-engines" }).click();
  await expect(page.locator(".ws")).toContainText("analytical-engines");
  await page.goto("/console/links");
  await expect(page.getByRole("link", { name: /engine/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /launch/ })).toHaveCount(0);
  // Back to the personal workspace for the tests after this one.
  await page.goto("/console/");
  await page.getByRole("button", { name: "Switch to ada" }).click();
  await expect(page.locator(".ws")).toContainText("ada");
});

test("signing out ends the session", async ({ page }) => {
  await page.goto("/console/");
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("status")).toContainText("You are signed out");
  await expectAccessible(page);
  await page.goto("/console/links");
  await expect(page).toHaveURL(/\/console\/signin/);
});
