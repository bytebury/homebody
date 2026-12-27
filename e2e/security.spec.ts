import { test, expect, signInAs, testEmail } from "./fixtures";

// Account security in the browser: ending sessions on other devices and
// running without Stripe. Admin promotion and sign-in codes are tested
// against the database in Rust (`#[sqlx::test]`).

test("signing out everywhere ends sessions on other devices", async ({
  browser,
  request,
}, testInfo) => {
  const email = testEmail(testInfo, "everywhere");
  const laptop = await browser.newContext();
  const phone = await browser.newContext();
  await signInAs(request, laptop, email, "free");
  await phone.addCookies(await laptop.cookies());

  const laptopPage = await laptop.newPage();
  await laptopPage.goto("/settings");
  await laptopPage.getByRole("button", { name: "Sign out everywhere" }).click();
  await laptopPage.waitForURL((url) => url.pathname === "/");

  const phonePage = await phone.newPage();
  expect((await phonePage.goto("/settings"))?.status()).toBe(401);

  await laptop.close();
  await phone.close();
});

test("without Stripe there is no billing to reach", async ({ page, request }, testInfo) => {
  await signInAs(request, page.context(), testEmail(testInfo, "free"), "free");
  await page.goto("/");
  await expect(page.locator("nav").getByRole("link", { name: "Upgrade" })).toHaveCount(0);
  expect((await page.goto("/upgrade"))?.status()).toBe(404);
});

test("responses ship strict CSP and security headers with zero browser violations", async ({
  page,
}) => {
  const violations: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && msg.text().toLowerCase().includes("content security policy")) {
      violations.push(msg.text());
    }
  });
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (event) => {
      console.error(`Content Security Policy violation: ${event.violatedDirective} ${event.blockedURI}`);
    });
  });

  const response = await page.goto("/");
  expect(response?.status()).toBe(200);
  const headers = response?.headers() ?? {};
  const csp = headers["content-security-policy"] ?? "";
  expect(csp).toContain("default-src 'self'");
  expect(csp).toContain("script-src 'self'");
  expect(csp).toContain("style-src 'self'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).not.toContain("unsafe-inline");
  expect(csp).not.toContain("unsafe-eval");
  expect(headers["x-content-type-options"]).toBe("nosniff");
  expect(headers["x-frame-options"]).toBe("DENY");
  expect(headers["referrer-policy"]).toBe("strict-origin-when-cross-origin");

  await page.goto("/sign-in");
  expect(violations).toEqual([]);
});

test("CSRF rejects cross-site, missing-header, and missing-token state changes", async ({
  page,
  request,
}, testInfo) => {
  const email = testEmail(testInfo, "csrf");
  await signInAs(request, page.context(), email, "free");
  await page.goto("/settings");

  // Missing Origin / Sec-Fetch-Site / X-CSRF-Token
  const noHeaders = await page.request.patch("/settings", {
    form: { first_name: "Mallory", last_name: "Evil" },
  });
  expect(noHeaders.status()).toBe(403);

  // Cross-site Origin
  const crossSite = await page.request.patch("/settings", {
    headers: {
      Origin: "https://evil.example",
      "Sec-Fetch-Site": "cross-site",
    },
    form: { first_name: "Mallory", last_name: "Evil" },
  });
  expect(crossSite.status()).toBe(403);

  // Same-origin headers but wrong X-CSRF-Token
  const origin = new URL(page.url()).origin;
  const wrongToken = await page.request.patch("/settings", {
    headers: {
      Origin: origin,
      "Sec-Fetch-Site": "same-origin",
      "X-CSRF-Token": "invalid-token",
    },
    form: { first_name: "Mallory", last_name: "Evil" },
  });
  expect(wrongToken.status()).toBe(403);
});
