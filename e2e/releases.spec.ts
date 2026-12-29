import { test, expect, signInAs, testEmail } from "./fixtures";

// The release form posts multipart (so it can carry an uploaded banner). CI runs
// without Bytebury, so this drives the same form through a linked banner; the
// upload and image cleanup are covered by the Rust tests in
// `use_cases/release_note/save_release_note_use_case.rs`.
test("an admin publishes, removes the cover of, and deletes a release", async ({
  page,
  context,
  request,
}, testInfo) => {
  await signInAs(request, context, testEmail(testInfo, "author"), "admin");
  const title = `v0.9.${testInfo.workerIndex} Cover test ${testInfo.testId}`;

  await page.goto("/releases");
  await page.getByRole("button", { name: "+ New Release" }).click();
  await page.getByLabel("Release Title / Version").fill(title);
  await page.getByLabel(/Banner Image URL/i).fill("https://example.com/cover.png");
  await page.getByLabel(/Release Notes/).fill("Body text.");
  await page.getByRole("button", { name: "Publish Release" }).click();

  await expect(page.getByRole("heading", { level: 1, name: title })).toBeVisible();
  const cover = page.locator("article > img");
  await expect(cover).toHaveAttribute("src", "https://example.com/cover.png");

  await page.getByRole("button", { name: "Edit Release" }).click();
  await page.getByLabel("Remove image").check();
  await Promise.all([
    page.waitForNavigation(),
    page.getByRole("button", { name: "Save Changes" }).click(),
  ]);
  await expect(cover).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: title })).toBeVisible();

  await page.getByRole("button", { name: "Edit Release" }).click();
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete" }).click();
  await expect(page).toHaveURL(/\/releases$/);
  await expect(page.getByText(title)).toHaveCount(0);
});

test("uploaded images aren't served without Bytebury, nor for made-up names", async ({
  request,
}) => {
  const response = await request.get("/releases/images/not-an-image.svg", { maxRedirects: 0 });
  expect(response.status()).toBe(404);
});
