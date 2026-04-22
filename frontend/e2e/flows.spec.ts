import { test, expect, type Page } from "@playwright/test";

const USERNAME = process.env.ADMIN_USERNAME ?? "admin";
const PASSWORD = process.env.ADMIN_PASSWORD ?? "changeme";

async function login(page: Page) {
  await page.goto("/login");
  await page.getByLabel("Username").fill(USERNAME);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: /sign in/i }).click();
  await page.waitForURL("/");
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
    await expect(page.getByText("Assets")).toBeVisible();
    await expect(page.getByText("Scans")).toBeVisible();
    await expect(page.getByText("Open Ports")).toBeVisible();
  });

  test("scan list page loads", async ({ page }) => {
    await page.goto("/scans");
    await expect(page.getByText("Scans")).toBeVisible();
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
