import { test, expect, signInAs, testEmail } from "./fixtures";

// The blog form posts multipart (so it can carry an uploaded cover). CI runs
// without Bytebury, so this drives the same form through a linked cover; the
// upload and image cleanup are covered by the Rust tests in
// `use_cases/blog/save_blog_use_case.rs`.
test("an admin publishes, removes the cover of, and deletes a post", async ({
  page,
  context,
  request,
}, testInfo) => {
  await signInAs(request, context, testEmail(testInfo, "author"), "admin");
  const title = `Cover test ${testInfo.testId}`;

  await page.goto("/blogs");
  await page.getByRole("button", { name: "New post" }).click();
  await page.getByLabel("Title").fill(title);
  await page.getByLabel(/cover image URL/i).fill("https://example.com/cover.png");
  await page.getByLabel(/Content/).fill("Body text.");
  await page.getByRole("button", { name: "Publish" }).click();

  await expect(page.getByRole("heading", { level: 1, name: title })).toBeVisible();
  const cover = page.locator("article > img");
  await expect(cover).toHaveAttribute("src", "https://example.com/cover.png");

  await page.getByRole("button", { name: "Edit" }).click();
  await page.getByLabel("Remove image").check();
  await page.getByRole("button", { name: "Save" }).click();
  await expect(cover).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: title })).toBeVisible();

  await page.getByRole("button", { name: "Edit" }).click();
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete" }).click();
  await expect(page).toHaveURL(/\/blogs$/);
  await expect(page.getByText(title)).toHaveCount(0);
});

test("uploaded images aren't served without Bytebury, nor for made-up names", async ({
  request,
}) => {
  const response = await request.get("/blogs/images/not-an-image.svg", { maxRedirects: 0 });
  expect(response.status()).toBe(404);
});
