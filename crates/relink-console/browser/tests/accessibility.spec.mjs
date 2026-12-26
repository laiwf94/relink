// Every page passes axe's WCAG 2.2 A and AA rules, in the light and the
// dark colour scheme, on a desktop and at 320 CSS pixels wide; reflows
// without scrolling sideways at that width (WCAG 1.4.10); and is usable
// with the keyboard alone.
import { test, expect, expectAccessible, PAGES } from "./console.mjs";

for (const scheme of ["light", "dark"]) {
  test.describe(`${scheme} scheme`, () => {
    test.use({ colorScheme: scheme });
    for (const [name, path] of Object.entries(PAGES)) {
      test(`${name} passes axe`, async ({ page }) => {
        await page.goto(path);
        await expect(page.locator("h1")).toBeVisible();
        await expectAccessible(page);
      });
    }
  });
}

test.describe("at 320 CSS pixels", () => {
  test.use({ viewport: { width: 320, height: 640 } });
  for (const [name, path] of Object.entries(PAGES)) {
    test(`${name} reflows and passes axe`, async ({ page }) => {
      await page.goto(path);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      // Wide data tables may scroll inside themselves; the page may not.
      expect(overflow, "the page scrolls sideways").toBeLessThanOrEqual(0);
      await expectAccessible(page);
    });
  }
});

test.describe("signed out", () => {
  test.use({ signedIn: false });
  test("the sign-in page passes axe", async ({ page }) => {
    await page.goto("/console/");
    await expect(page).toHaveURL(/\/console\/signin\?return_to=/);
    await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
    await expectAccessible(page);
  });
});

test("the first Tab shows the skip link, which moves focus to the content", async ({ page }) => {
  await page.goto("/console/links");
  await page.keyboard.press("Tab");
  const skip = page.getByRole("link", { name: "Skip to content" });
  await expect(skip).toBeFocused();
  await expect(skip).toBeInViewport();
  await page.keyboard.press("Enter");
  await expect(page.locator("main")).toBeFocused();
  // The next stop is the page's own first control, not the navigation.
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "New link" })).toBeFocused();
});

test("every focusable control shows a focus indicator", async ({ page }) => {
  for (const path of ["/console/links/split", "/console/members", "/console/webhooks/1", "/console/analytics"]) {
    await page.goto(path);
    // Walk the page with Tab and check each stop draws an outline.
    const seen = new Set();
    for (let i = 0; i < 80; i++) {
      await page.keyboard.press("Tab");
      const stop = await page.evaluate(() => {
        const el = document.activeElement;
        if (!el || el === document.body) return null;
        const s = getComputedStyle(el);
        return {
          id: `${el.tagName}#${el.id}.${el.getAttribute("name") ?? ""}:${el.textContent?.trim().slice(0, 30)}`,
          outline: s.outlineStyle !== "none" && parseFloat(s.outlineWidth) >= 2,
          // Checkboxes and radios take accent-color's own focus ring.
          native: el.type === "checkbox" || el.type === "radio",
        };
      });
      if (!stop) break;
      if (seen.has(stop.id)) break;
      seen.add(stop.id);
      expect(stop.outline || stop.native, `${path}: no focus indicator on ${stop.id}`).toBe(true);
    }
    expect(seen.size, `${path}: Tab reached the page's controls`).toBeGreaterThan(5);
  }
});

test("navigation marks the current page", async ({ page }) => {
  await page.goto("/console/keys");
  const nav = page.getByRole("navigation", { name: "Console" });
  await expect(nav.getByRole("link", { name: "API keys" })).toHaveAttribute("aria-current", "page");
  await expect(nav.locator('[aria-current="page"]')).toHaveCount(1);
});
