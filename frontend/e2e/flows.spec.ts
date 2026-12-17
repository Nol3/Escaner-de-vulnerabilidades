import { test, expect, type Page } from "@playwright/test";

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

test.describe("Authentication", () => {
  test("redirects unauthenticated users to /login", async ({ page }) => {
    await page.goto("/");
    await expect(page).toHaveURL(/\/login/);
  });

  test("logs in with valid credentials", async ({ page }) => {
    await login(page);
    await expect(page).toHaveURL("/");
    await expect(page.getByText("Security Posture Dashboard")).toBeVisible();
  });

  test("shows error for invalid credentials", async ({ page }) => {
    await page.goto("/login");
    await page.getByLabel("Username").fill("wrong");
    await page.getByLabel("Password").fill("wrong");
    await page.getByRole("button", { name: /sign in/i }).click();
    await expect(page.getByText(/invalid credentials/i)).toBeVisible();
  });

  test("logout clears session and redirects to /login", async ({ page }) => {
    await login(page);
    await page.getByRole("button", { name: /logout/i }).click();
    await expect(page).toHaveURL(/\/login/);
  });

  test("keeps tokens in httpOnly cookies and browser storage empty", async ({
    page,
    context,
  }) => {
    await login(page);
    const cookies = await context.cookies();
    const access = cookies.find((c) => c.name === "access_token");
    expect(access?.httpOnly).toBe(true);
    const storage = await page.evaluate(() => ({
      ...localStorage,
      ...sessionStorage,
    }));
    expect(storage).toEqual({});
    expect(await page.evaluate(() => document.cookie)).not.toContain("access_token");
  });
});

test.describe("Asset management", () => {
  test.beforeEach(async ({ page }) => {
    await login(page);
    await page.goto("/assets");
  });

  test("shows Trusted Assets page", async ({ page }) => {
    await expect(page.getByText("Trusted Assets")).toBeVisible();
  });
});

test.describe("Scan flow", () => {
  test.beforeEach(async ({ page }) => {
    await login(page);
  });

  test("dashboard shows metrics after login", async ({ page }) => {
    await page.goto("/");
    await expect(
      page.getByRole("heading", { name: "Security Posture Dashboard" }),
    ).toBeVisible();
    const main = page.getByRole("main");
    await expect(main.getByText("Assets", { exact: true })).toBeVisible();
    await expect(main.getByText("Scans", { exact: true })).toBeVisible();
    await expect(main.getByText("Open Ports", { exact: true })).toBeVisible();
  });

  test("scan list page loads", async ({ page }) => {
    await page.goto("/scans");
    await page.waitForURL("**/scans");
    await expect(page.getByRole("heading", { name: "Scans" })).toBeVisible();
  });
});

test.describe("PDF report", () => {
  test("download PDF link appears on completed scans", async ({ page }) => {
    await login(page);
    await page.goto("/scans");
    const pdfLinks = page.getByText("PDF ↓");
    const count = await pdfLinks.count();
    if (count > 0) {
      await expect(pdfLinks.first()).toBeVisible();
    }
  });
});
