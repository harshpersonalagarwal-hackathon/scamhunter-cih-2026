import fs from "node:fs";
import path from "node:path";

import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const FIXTURES_DIR = path.resolve(import.meta.dirname, "../../fixtures/cases");

async function expect_zero_axe_violations(page: import("@playwright/test").Page, label: string) {
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations, `Axe violations on ${label}`).toEqual([]);
}

async function wait_for_verdict(page: import("@playwright/test").Page) {
  const card = page.locator("[data-verdict]");
  await expect(card).toBeVisible({ timeout: 25_000 });
  return card;
}

test.describe("ScamHunter End-to-End Flows & Accessibility", () => {
  test("e2e_01 RTO e-Challan APK demo -> SUSPICIOUS -> 1930 Pack PDF -> Verify match", async ({
    page,
  }, test_info) => {
    await page.goto("/");
    await page.getByRole("button", { name: /rto e-challan apk/i }).click();

    const verdict_card = await wait_for_verdict(page);
    await expect(verdict_card).toHaveAttribute("data-verdict", "SUSPICIOUS");

    // APK-16: cert SHA-256 64-hex shown in mono font + plain-English SMS permission
    await expect(page.getByText(/can read your sms, including otps/i)).toBeVisible();
    const cert_code = page.getByTestId("apk_cert_sha256").first();
    await expect(cert_code).toBeVisible();
    const cert_text = (await cert_code.textContent())?.trim() ?? "";
    expect(cert_text).toMatch(/^[0-9a-f]{64}$/);

    // GoldenHourCallout -> Build 1930 complaint pack -> Download -> Verify match
    await page.getByTestId("toggle_pack_form_btn").click();
    await page.getByLabel(/amount lost/i).fill("15000");
    await page.getByLabel(/12-digit utr/i).fill("412345678901");
    await page.getByLabel(/bank or payment app/i).fill("Fixture Bank");
    await page.getByLabel(/suspect number/i).fill("rto@fixtureupi");
    await page.getByLabel(/what happened/i).fill("Installed APK from SMS link and lost INR 15000.");
    await page.getByRole("button", { name: /generate 1930 pdf pack/i }).click();

    await expect(page.getByTestId("pack_result_card")).toBeVisible({ timeout: 15_000 });
    const manifest_sha = (await page.getByTestId("pack_manifest_sha256").textContent())?.trim() ?? "";
    expect(manifest_sha).toMatch(/^[0-9a-f]{64}$/);

    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.getByTestId("pack_download_btn").click(),
    ]);
    const pdf_path = test_info.outputPath("downloaded_pack.pdf");
    await download.saveAs(pdf_path);
    expect(fs.statSync(pdf_path).size).toBeGreaterThan(1000);

    // Navigate to Verify PDF and confirm "match"
    await page.getByRole("link", { name: /verify a downloaded pdf pack/i }).click();
    await expect(page).toHaveURL(/\/verify$/);
    await page.getByTestId("verify_pdf_input").setInputFiles(pdf_path);
    const verify_card = page.getByTestId("verify_result_card");
    await expect(verify_card).toBeVisible({ timeout: 15_000 });
    await expect(verify_card).toHaveAttribute("data-verify-status", "match");
  });

  test("e2e_02_04_05 demo scenarios Investment shot, KYC SMS, Refund QR -> SUSPICIOUS", async ({
    page,
  }) => {
    for (const btn_regex of [
      /kyc block sms/i,
      /investment whatsapp screenshot/i,
      /refund upi qr/i,
    ]) {
      await page.goto("/");
      await page.getByRole("button", { name: btn_regex }).click();
      const card = await wait_for_verdict(page);
      await expect(card).toHaveAttribute("data-verdict", "SUSPICIOUS");
    }
  });

  test("e2e_03_hi Section 6 Hindi E2E: APK demo + 1930 Hindi PDF pack + Verify match", async ({
    page,
  }, test_info) => {
    await page.goto("/");
    await page.getByRole("button", { name: "हिंदी" }).click();
    await expect(
      page.getByRole("heading", { name: /संदिग्ध संदेश, लिंक, क्यूआर कोड या एपीके जांचें/ }),
    ).toBeVisible();

    await page.getByRole("button", { name: /आरटीओ ई-चालान एपीके/ }).click();
    const card = await wait_for_verdict(page);
    await expect(card).toHaveAttribute("data-verdict", "SUSPICIOUS");
    await expect(card).toContainText("धोखाधड़ी के संकेत मिले");

    await page.getByTestId("toggle_pack_form_btn").click();
    await page.getByLabel(/कटी राशि/i).fill("9000");
    await page.getByLabel(/12-अंकीय utr/i).fill("987654321012");
    await page.getByLabel(/बैंक या पेमेंट ऐप/i).fill("फिक्स्चर बैंक");
    await page.getByLabel(/संदिग्ध नंबर/i).fill("fraud@fixtureupi");
    await page.getByLabel(/घटना का विवरण/i).fill("ई-चालान एपीके से पैसे कट गए।");
    await page.getByRole("button", { name: /1930 पीडीएफ पैक तैयार करें/ }).click();

    await expect(page.getByTestId("pack_result_card")).toBeVisible({ timeout: 15_000 });
    const [dl] = await Promise.all([
      page.waitForEvent("download"),
      page.getByTestId("pack_download_btn").click(),
    ]);
    const hi_pdf = test_info.outputPath("pack_hi.pdf");
    await dl.saveAs(hi_pdf);
    expect(fs.statSync(hi_pdf).size).toBeGreaterThan(1000);

    await page.getByRole("link", { name: /पीडीएफ जांचें/ }).click();
    await page.getByTestId("verify_pdf_input").setInputFiles(hi_pdf);
    await expect(page.getByTestId("verify_result_card")).toHaveAttribute(
      "data-verify-status",
      "match",
      { timeout: 15_000 },
    );
  });

  test("e2e_11 Marathi UI full flow renders cleanly and detects scam", async ({ page }) => {
    await page.goto("/");
    await page.getByRole("button", { name: "मराठी" }).click();
    await expect(
      page.getByRole("heading", { name: /संशयास्पद संदेश, लिंक, क्यूआर कोड किंवा एपीके तपासा/ }),
    ).toBeVisible();

    await page.getByRole("button", { name: /केवायसी ब्लॉक एसएमएस/ }).click();
    const card = await wait_for_verdict(page);
    await expect(card).toHaveAttribute("data-verdict", "SUSPICIOUS");
    await expect(card).toContainText("फसवणुकीची लक्षणे आढळली");
  });

  test("e2e_06_07_10 benign neutral caveat without callout, blank image I, IndexedDB history", async ({
    page,
  }) => {
    await page.goto("/");
    await page
      .getByRole("textbox")
      .fill("Did you visit the bank branch today? Yes, Fixture Bank is closed on Saturday.");
    await page.getByRole("button", { name: /check now/i }).click();

    const card = await wait_for_verdict(page);
    await expect(card).toHaveAttribute("data-verdict", "NO_STRONG_EVIDENCE");
    await expect(card).toContainText(
      "We found no strong signs of a scam. This does not mean it is safe.",
    );
    await expect(page.getByTestId("golden_hour_callout")).toHaveCount(0);

    // E2E-07: blank image -> INCONCLUSIVE
    await page.goto("/");
    await page
      .getByTestId("drop_zone_input")
      .setInputFiles(path.join(FIXTURES_DIR, "image/shot_edge_blank.png"));
    await page.getByRole("button", { name: /check now/i }).click();
    const inc_card = await wait_for_verdict(page);
    await expect(inc_card).toHaveAttribute("data-verdict", "INCONCLUSIVE");

    // E2E-10: history persists across reload and clears
    await page.getByRole("link", { name: /^history$/i }).click();
    await expect(page.getByTestId("history_list")).toBeVisible();
    await page.reload();
    await expect(page.getByTestId("history_list")).toBeVisible();
    await page.getByTestId("history_clear_btn").click();
    await expect(page.getByTestId("history_empty_state")).toBeVisible();
  });

  test("e2e_12_13_axe zero violations and no horizontal overflow at 360px and 1280px light/dark", async ({
    page,
  }) => {
    // Run one quick check so /check/:id has live data for axe inspection
    await page.goto("/");
    await page.getByRole("button", { name: /kyc block sms/i }).click();
    await wait_for_verdict(page);
    const check_url = page.url();

    const routes = ["/", check_url.replace(/^http:\/\/127\.0\.0\.1:5174/, ""), "/verify", "/history", "/about"];
    const viewports = [
      { width: 360, height: 800, label: "360" },
      { width: 1280, height: 800, label: "1280" },
    ];

    for (const vp of viewports) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      for (const theme of ["light", "dark"] as const) {
        await page.evaluate((t) => {
          window.localStorage.setItem("scamhunter_theme", t);
          document.documentElement.classList.toggle("dark", t === "dark");
        }, theme);
        await page.waitForTimeout(200);
        for (const route of routes) {
          await page.goto(route);
          await page.evaluate((t) => {
            window.localStorage.setItem("scamhunter_theme", t);
            document.documentElement.classList.toggle("dark", t === "dark");
          }, theme);
          await page.waitForTimeout(200);
          if (route.startsWith("/check/")) {
            await wait_for_verdict(page);
          }
          const overflow = await page.evaluate(
            () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
          );
          expect(overflow, `Horizontal overflow on ${route} (${vp.label}, ${theme})`).toBe(false);
          await expect_zero_axe_violations(page, `${route} (${vp.label}, ${theme})`);
        }
      }
    }
  });
});
