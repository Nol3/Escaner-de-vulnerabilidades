import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

const USERNAME = process.env.ADMIN_USERNAME ?? "admin";
const PASSWORD = process.env.ADMIN_PASSWORD ?? "changeme";

async function login(page: Page) {
  await page.goto("/login");
  await page.getByLabel("Username").fill(USERNAME);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: /sign in/i }).click();
  await page.waitForURL("/");
  await expect(
    page.getByRole("heading", { name: "Security Posture Dashboard" }),
  ).toBeVisible();
}

async function analyze(page: Page) {
  return new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
}

test.describe("Accessibility (axe WCAG 2.1 A/AA)", () => {
  test("login page has no automated violations", async ({ page }) => {
    await page.goto("/login");
    const results = await analyze(page);
    expect(results.violations).toEqual([]);
  });

  test("dashboard and scan list have no automated violations", async ({ page }) => {
    await login(page);
    const dashboard = await analyze(page);
    expect(dashboard.violations).toEqual([]);

    await page.goto("/scans");
    await page.waitForURL("**/scans");
    const scans = await analyze(page);
    expect(scans.violations).toEqual([]);
  });

  test("assets page and settings have no automated violations", async ({ page }) => {
    await login(page);
    await page.goto("/assets");
    await page.waitForURL("**/assets");
    const assets = await analyze(page);
    expect(assets.violations).toEqual([]);

    await page.goto("/settings");
    await page.waitForURL("**/settings");
    const settings = await analyze(page);
    expect(settings.violations).toEqual([]);
  });
});
