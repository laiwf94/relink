// Browser and accessibility tests of the console (development only).
// Playwright starts the console over its in-memory backend
// (examples/console_demo.rs) and drives Chromium through every page.
import { defineConfig, devices } from "@playwright/test";

const port = Number(process.env.RELINK_CONSOLE_PORT ?? 4180);
export const baseURL = `http://127.0.0.1:${port}`;

export default defineConfig({
  testDir: "tests",
  // The tests share one seeded backend and some of them change it, so
  // they run one at a time, in file order.
  workers: 1,
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: process.env.CI ? [["list"], ["github"]] : "list",
  use: {
    baseURL,
    trace: "off",
    screenshot: "only-on-failure",
    ...devices["Desktop Chrome"],
  },
  webServer: {
    command: `cargo run --quiet -p relink-console --example console_demo -- 127.0.0.1:${port}`,
    cwd: "../../..",
    url: `${baseURL}/console/signin`,
    // The first run compiles the example.
    timeout: 600_000,
    reuseExistingServer: !process.env.CI,
    stdout: "pipe",
  },
});
