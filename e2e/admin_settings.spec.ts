import { expect, signInAs, test, testEmail } from "./fixtures";

test("admins configure app settings in /admin/settings and changes apply immediately", async ({
  page,
  request,
}, testInfo) => {
  await signInAs(request, page.context(), testEmail(testInfo, "admin"), "admin");

  await page.goto("/admin/settings");
  await expect(page.getByRole("heading", { name: "App Settings" })).toBeVisible();
  // Site URL hint shows the inferred origin from the request.
  await expect(page.getByText(/Leave blank to infer automatically/)).toContainText("http://127.0.0.1:");

  const originalName = await page.getByLabel("App name").inputValue();
  await page.getByLabel("App name").fill("Configured Studio");
  await page.getByLabel(/Twitter \/ X handle/).fill("@configuredstudio");
  await page.getByRole("button", { name: "Save settings" }).click();

  await expect(page.locator(".navbar-brand")).toHaveText("Configured Studio");
  const manifest = await (await request.get("/site.webmanifest")).json();
  expect(manifest.name).toBe("Configured Studio");

  // Restore original app name so sibling specs aren't affected.
  await page.getByLabel("App name").fill(originalName || "Homebody");
  await page.getByLabel(/Twitter \/ X handle/).fill("");
  await page.getByRole("button", { name: "Save settings" }).click();
  await expect(page.locator(".navbar-brand")).toHaveText(originalName || "Homebody");
});

test("non-admins cannot access /admin/settings", async ({ page, request }, testInfo) => {
  await signInAs(request, page.context(), testEmail(testInfo, "member"), "free");
  const response = await page.goto("/admin/settings");
  expect(response?.status()).toBe(403);
});
