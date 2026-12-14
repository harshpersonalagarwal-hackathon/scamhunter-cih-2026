import fs from "node:fs";
import path from "node:path";

import { expect, test } from "@playwright/test";

const OUT_DIR = path.resolve(import.meta.dirname, "../docs/demo");

test("record 1280x720 demo walkthrough video", async ({ browser }) => {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const context = await browser.newContext({
    viewport: { width: 1280, height: 720 },
    recordVideo: { dir: OUT_DIR, size: { width: 1280, height: 720 } },
  });
  const page = await context.newPage();

  // 1. Landing & SMS KYC check (case a27)
  await page.goto("/");
  await page.waitForTimeout(1200);
  await page.getByRole("button", { name: /kyc block sms/i }).click();
  await expect(page.locator("[data-verdict]")).toHaveAttribute("data-verdict", "SUSPICIOUS", {
    timeout: 25_000,
  });
  await page.waitForTimeout(2000);

  // 2. RTO e-Challan APK check -> Plain-English SMS perms + SHA-256 + Pack -> Verify
  await page.getByRole("link", { name: /check another message/i }).click();
  await page.waitForTimeout(1000);
  await page.getByRole("button", { name: /rto e-challan apk/i }).click();
  await expect(page.locator("[data-verdict]")).toHaveAttribute("data-verdict", "SUSPICIOUS", {
    timeout: 25_000,
  });
  await page.waitForTimeout(1800);

  // 3. "Already paid?" -> Build 1930 PDF Pack -> Verify match
  await page.getByTestId("toggle_pack_form_btn").click();
  await page.getByLabel(/amount lost/i).fill("15000");
  await page.getByLabel(/12-digit utr/i).fill("412345678901");
  await page.getByLabel(/bank or payment app/i).fill("SBI");
  await page.getByLabel(/suspect number/i).fill("rto@fixtureupi");
  await page.getByLabel(/what happened/i).fill("Paid after fake RTO e-Challan SMS and APK.");
  await page.waitForTimeout(800);
  await page.getByRole("button", { name: /generate 1930 pdf pack/i }).click();
  await expect(page.getByTestId("pack_result_card")).toBeVisible({ timeout: 15_000 });
  await page.waitForTimeout(1800);

  const [dl] = await Promise.all([
    page.waitForEvent("download"),
    page.getByTestId("pack_download_btn").click(),
  ]);
  const saved_pdf = path.join(OUT_DIR, "demo_sample_pack.pdf");
  await dl.saveAs(saved_pdf);

  await page.getByRole("link", { name: /verify a downloaded pdf pack/i }).click();
  await expect(page).toHaveURL(/\/verify$/);
  await page.getByTestId("verify_pdf_input").setInputFiles(saved_pdf);
  await expect(page.getByTestId("verify_result_card")).toHaveAttribute("data-verify-status", "match", {
    timeout: 15_000,
  });
  await page.waitForTimeout(1800);

  const video = page.video();
  await context.close();
  if (video) {
    const raw_path = await video.path();
    const final_path = path.join(OUT_DIR, "scamhunter_demo_1280x720.webm");
    fs.renameSync(raw_path, final_path);
  }
  if (fs.existsSync(saved_pdf)) {
    fs.unlinkSync(saved_pdf);
  }
});
