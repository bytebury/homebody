import { test, expect, issueSignInCode, signInAs, testEmail } from "./fixtures";
import type { Page } from "@playwright/test";

// Accounts can be created at `/sign-up` with any email address. They start
// unverified and only get a session once the emailed code is entered, which
// is also how they sign in at `/sign-in` from then on. Mail delivery is
// unreachable in tests, so codes come from the test-auth shim.

async function signUp(page: Page, first: string, last: string, email: string) {
  await page.goto("/sign-up");
  await page.getByLabel("First name").fill(first);
  await page.getByLabel("Last name").fill(last);
  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Sign Up with Email" }).click();
  await expect(page.locator("#otp_delivery_help")).toBeVisible();
}

async function hasSession(page: Page) {
  return (await page.context().cookies()).some((c) => c.name === "auth_token");
}

test("signing up with email verifies the address, then signs in with a code", async ({
  page,
  request,
}, testInfo) => {
  const email = testEmail(testInfo, "signup");

  // Hand-typed addresses are folded to lowercase.
  await signUp(page, "Ada", "Lovelace", email.toUpperCase());
  await expect(page.locator("#sign_in_form")).toContainText(email);
  await expect(page.getByLabel("Verification code")).toBeVisible();

  // Until the code is entered the account exists but has no session.
  expect(await hasSession(page)).toBe(false);

  // A wrong guess spends one of the five attempts, and says no more than an
  // unknown address would.
  const code = await issueSignInCode(request, email);
  const wrong = code === "000000" ? "111111" : "000000";
  await page.getByLabel("Verification code").fill(wrong);
  await page.getByRole("button", { name: "Verify Email" }).click();
  await expect(page.locator("#sign_in_form [role=alert]")).toContainText(
    "That code is wrong or has expired.",
  );

  await page.getByLabel("Verification code").fill(code);
  await page.getByRole("button", { name: "Verify Email" }).click();
  await page.waitForURL((url) => url.pathname === "/");
  await page.getByLabel("Account menu").click();
  await expect(page.locator("details.account-menu .menu-items")).toContainText("Ada Lovelace");
  expect(await hasSession(page)).toBe(true);

  // The session cookie lasts as long as the token (a year), so it survives
  // closing the browser. Without a Max-Age it would be a session cookie,
  // which Playwright reports as expires === -1.
  const auth = (await page.context().cookies()).find(
    (c) => c.name === "auth_token",
  )!;
  const days = (auth.expires - Date.now() / 1000) / 86_400;
  expect(days).toBeGreaterThan(364);
  expect(days).toBeLessThanOrEqual(365);

  // Signed out, the now-verified account signs back in from /sign-in.
  // (Replay and attempt limits are tested against the database in Rust.)
  await page.context().clearCookies();
  await page.goto("/sign-in");
  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Email Me a Sign-in Code" }).click();
  await page
    .getByLabel("Sign-in code")
    .fill(await issueSignInCode(request, email));
  await page.getByRole("button", { name: "Sign In" }).click();
  await page.waitForURL((url) => url.pathname === "/");
  await page.getByLabel("Account menu").click();
  await expect(page.locator("details.account-menu .menu-items")).toContainText("Ada Lovelace");
});

test("signing in doesn't reveal whether an address has an account", async ({
  page,
}, testInfo) => {
  const email = testEmail(testInfo, "nobody");

  await page.goto("/sign-in");
  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Email Me a Sign-in Code" }).click();
  await expect(page.locator("#sign_in_form")).toContainText(
    `If ${email} has an account, we just emailed it a 6-digit code.`,
  );
  await expect(page.getByLabel("Sign-in code")).toBeVisible();
});


// The "Reviewer sign-in" feature toggle: the addresses an admin lists on it
// sign in with no emailed code, for an outside reviewer who can't read the
// inbox one goes to.
test("addresses on the reviewer sign-in toggle skip the code while it is on", async ({
  page,
  request,
  context,
}, testInfo) => {
  const reviewer = testEmail(testInfo, "reviewer");
  const enterEmail = async (email: string) => {
    await page.goto("/sign-in");
    await page.getByLabel("Email").fill(email);
    await page.getByRole("button", { name: "Email Me a Sign-in Code" }).click();
  };
  const codeField = page.getByLabel("Sign-in code");

  // An admin lists the address on the Feature Toggles page and switches it on.
  await signInAs(request, context, testEmail(testInfo, "toggle-admin"), "admin");
  await page.goto("/admin/feature-toggles");
  const card = page.locator(".feature-toggle", { hasText: "Reviewer sign-in" });
  const list = card.getByLabel("Reviewer email addresses (comma-separated)");
  const onSwitch = card.getByRole("checkbox");
  // Flipping the switch saves at once, with the typed list; Save saves the
  // list alone. Returns the PATCH's status.
  const save = async (value: string, on: boolean) => {
    await list.fill(value);
    const response = page.waitForResponse(
      (r) => r.url().includes("/admin/feature-toggles/") && r.request().method() === "PATCH",
    );
    const wasOn = await onSwitch.isChecked();
    if (wasOn !== on) await onSwitch.click();
    else await card.getByRole("button", { name: "Save" }).click();
    const status = (await response).status();
    // A refused switch flips back, so the page never shows a state that
    // wasn't saved.
    if (status !== 200) await expect(onSwitch).toBeChecked({ checked: wasOn });
    return status;
  };
  // An admin's own address can't go on the list and a typo is refused. It
  // can be switched on with nobody listed yet, which lets nobody in.
  expect(await save(`${reviewer}, playwright+listed-admin@example.com`, true)).toBe(400);
  expect(await save(`${reviewer}, not-an-email`, true)).toBe(400);
  expect(await save("", true)).toBe(200);
  await page.goto("/admin/feature-toggles");
  await expect(onSwitch).toBeChecked();
  expect(await save(` ${reviewer.toUpperCase()} `, true)).toBe(200);
  await page.goto("/admin/feature-toggles");
  await expect(list).toHaveValue(reviewer);
  await context.clearCookies();

  // Straight in, as a new account, with no code step.
  await enterEmail(reviewer);
  await page.waitForURL((url) => url.pathname === "/");
  await page.getByLabel("Account menu").click();
  await expect(page.locator("details.account-menu .menu-items")).toContainText("App Reviewer");
  await context.clearCookies();

  // Everyone else still needs a code.
  await enterEmail(testEmail(testInfo, "not-a-reviewer"));
  await expect(codeField).toBeVisible();

  // Switched off, the listed address needs one too.
  await signInAs(request, context, testEmail(testInfo, "toggle-admin"), "admin");
  await page.goto("/admin/feature-toggles");
  expect(await save(reviewer, false)).toBe(200);
  await context.clearCookies();
  await enterEmail(reviewer);
  await expect(codeField).toBeVisible();
});

test("localhost debug builds offer a quick local development sign-in panel", async ({
  page,
}, testInfo) => {
  const email = testEmail(testInfo, "local-dev");

  await page.goto("/sign-in");
  const devPanel = page.getByRole("region", { name: "Local development sign-in" });
  await expect(devPanel).toBeVisible();

  await devPanel.getByLabel("Account address").fill(email);
  await devPanel.getByLabel("Account role").selectOption("admin");
  await devPanel.getByRole("button", { name: "Continue locally" }).click();

  await page.waitForURL((url) => url.pathname === "/");
  await expect(page.getByLabel("Account menu")).toBeVisible();
  // Confirm admin role was granted by visiting an admin route.
  await page.goto("/admin/monitoring");
  await expect(page.getByRole("heading", { name: "Monitoring", level: 1 })).toBeVisible();
});

test("sign-in and sign-up pages show the app icon and link to each other", async ({
  page,
}) => {
  await page.goto("/sign-in");
  const main = page.locator("main");
  await expect(main.locator('a[aria-label*="home"] svg.pixel-art')).toBeVisible();
  await expect(main.getByText("Don't have an account?")).toBeVisible();
  await main.getByRole("link", { name: "Create an account" }).click();

  await page.waitForURL((url) => url.pathname === "/sign-up");
  await expect(main.locator('a[aria-label*="home"] svg.pixel-art')).toBeVisible();
  await expect(main.getByText("Already have an account?")).toBeVisible();
  await main.getByRole("link", { name: "Sign in", exact: true }).click();

  await page.waitForURL((url) => url.pathname === "/sign-in");
});
