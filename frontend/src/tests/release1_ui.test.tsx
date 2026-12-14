import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AppRoutes } from "../app";
import { CheckTimeline } from "../components/check_timeline";
import { DemoChips } from "../components/demo_chips";
import { ErrorState } from "../components/error_state";
import { EvidenceList } from "../components/evidence_list";
import { GoldenHourCallout } from "../components/golden_hour_callout";
import { PasteBox } from "../components/paste_box";
import { VerdictCard } from "../components/verdict_card";
import { EN_TRANSLATIONS } from "../i18n/en";
import { HI_TRANSLATIONS } from "../i18n/hi";
import { MR_TRANSLATIONS } from "../i18n/mr";
import { i18n } from "../i18n";
import { ShareTargetPage } from "../pages/share_target_page";
import { format_inr } from "../utils/format_inr";
import { get_initial_theme } from "../utils/theme";

function wrap_router(node: React.ReactNode) {
  return <MemoryRouter>{node}</MemoryRouter>;
}

describe("Release 1 UI checks", () => {
  beforeEach(async () => {
    window.localStorage.clear();
    document.documentElement.classList.remove("dark");
    await i18n.changeLanguage("en");
  });

  it("ui_03 detects a link in PasteBox and shows link detected chip", () => {
    const on_submit = vi.fn();
    render(wrap_router(<PasteBox submitting={false} on_submit={on_submit} />));
    expect(screen.queryByTestId("link_detected_chip")).not.toBeInTheDocument();

    const textarea = screen.getByRole("textbox");
    fireEvent.change(textarea, { target: { value: "Verify at hxxps://fixturebank[.]example" } });
    expect(screen.getByTestId("link_detected_chip")).toHaveTextContent("Link detected");

    fireEvent.click(screen.getByRole("button", { name: /check now/i }));
    expect(on_submit).toHaveBeenCalledWith("Verify at hxxps://fixturebank[.]example");
  });

  it("ui_04 triggers right scenario name from DemoChips", () => {
    const on_select = vi.fn();
    render(wrap_router(<DemoChips disabled={false} on_select={on_select} />));

    fireEvent.click(screen.getByRole("button", { name: /digital arrest call/i }));
    fireEvent.click(screen.getByRole("button", { name: /kyc block sms/i }));
    fireEvent.click(screen.getByRole("button", { name: /rto e-challan apk/i }));

    expect(on_select).toHaveBeenNthCalledWith(1, "digital_arrest");
    expect(on_select).toHaveBeenNthCalledWith(2, "fake_kyc_link");
    expect(on_select).toHaveBeenNthCalledWith(3, "echallan_apk");
  });

  it("ui_05_ui_06 renders timeline steps in order and displays failed step cleanly", () => {
    render(
      wrap_router(
        <CheckTimeline
          events={[
            {
              seq: 1,
              step: "received",
              status: "completed",
              summary: "Input received",
              timestamp: "2026-12-14T10:00:00Z",
            },
            {
              seq: 2,
              step: "ocr",
              status: "failed",
              summary: "Timeout",
              timestamp: "2026-12-14T10:00:02Z",
            },
            {
              seq: 3,
              step: "trust",
              status: "completed",
              summary: "Trust checks complete",
              timestamp: "2026-12-14T10:00:03Z",
            },
          ]}
        />,
      ),
    );

    const items = screen.getAllByRole("listitem");
    expect(items.map((el) => el.getAttribute("data-step"))).toEqual(["received", "ocr", "trust"]);
    expect(items[1]).toHaveAttribute("data-status", "failed");
    expect(items[1]).toHaveTextContent(/step could not finish/i);
  });

  it("ui_07_ui_08 renders VerdictCard with role status, neutral caveat, and zero positive safety claim", () => {
    const cases = [
      {
        verdict: "SUSPICIOUS" as const,
        label: "Warning signs found",
        token_class: "bg-verdict-suspicious-bg",
      },
      {
        verdict: "NO_STRONG_EVIDENCE" as const,
        label: "No strong signs of a scam",
        token_class: "bg-verdict-clear-bg",
      },
      {
        verdict: "INCONCLUSIVE" as const,
        label: "Could not finish checking",
        token_class: "bg-verdict-inconclusive-bg",
      },
    ];

    for (const item of cases) {
      const { unmount } = render(
        wrap_router(<VerdictCard verdict={item.verdict} score={40} summary="Plain summary text" />),
      );
      const status_el = screen.getByRole("status");
      expect(status_el).toHaveAttribute("data-verdict", item.verdict);
      expect(status_el.className).toContain(item.token_class);
      expect(status_el).toHaveTextContent(item.label);
      const rendered_text = (status_el.textContent ?? "").toLowerCase();
      if (item.verdict === "NO_STRONG_EVIDENCE") {
        expect(status_el).toHaveTextContent(
          "We found no strong signs of a scam. This does not mean it is safe.",
        );
      }
      expect(rendered_text.replaceAll("this does not mean it is safe", "")).not.toMatch(/\bsafe\b/);
      unmount();
    }
  });

  it("ui_09 EvidenceList renders source tags and toggles detail", () => {
    render(
      wrap_router(
        <EvidenceList
          reasons={["The link looks fake."]}
          checked={["intake", "url_lookalike"]}
          evidence_items={[
            {
              rule_hint: "url.typosquat",
              kind: "url",
              title: "Lookalike domain",
              detail: "Host mimics fixturebank.bank.in",
              weight_hint: 60,
              source: "trust",
              confidence: 1,
            },
          ]}
        />,
      ),
    );

    expect(screen.getByTestId("evidence_source_tag")).toHaveTextContent("trust");
    expect(screen.queryByText("Host mimics fixturebank.bank.in")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /show detail/i }));
    expect(screen.getByText("Host mimics fixturebank.bank.in")).toBeInTheDocument();
  });

  it("apk_16 EvidenceList shows plain-language APK permissions and 64-hex mono cert hash", () => {
    const sample_sha = "86f33333c5de784506e48746dd0e1beb59f39ffefa489ea32c3b58e055e4f43f";
    render(
      wrap_router(
        <EvidenceList
          reasons={["This unverified APK asks to read your SMS, including OTPs."]}
          checked={["intake", "apk", "official_apps_registry"]}
          evidence_items={[
            {
              rule_hint: "apk.perm_sms",
              kind: "apk",
              title: "Can read your SMS, including OTPs",
              detail: "Declares READ_SMS, RECEIVE_SMS",
              weight_hint: 35,
              source: "apk",
              confidence: 1,
            },
            {
              rule_hint: "apk.cert_sha256",
              kind: "apk",
              title: "Signing certificate SHA-256",
              detail: `App RTO e-Challan (org.fixture.echallan) cert ${sample_sha}.`,
              weight_hint: 0,
              source: "apk",
              confidence: 1,
            },
          ]}
        />,
      ),
    );

    expect(screen.getByText("Can read your SMS, including OTPs")).toBeInTheDocument();
    const sha_el = screen.getByTestId("apk_cert_sha256");
    expect(sha_el).toHaveTextContent(sample_sha);
    expect(sha_el.className).toContain("font-mono");
  });

  it("ui_10 GoldenHourCallout renders only for SUSPICIOUS and INCONCLUSIVE", () => {
    const { rerender } = render(wrap_router(<GoldenHourCallout verdict="SUSPICIOUS" />));
    expect(screen.getByTestId("golden_hour_callout")).toBeInTheDocument();

    rerender(wrap_router(<GoldenHourCallout verdict="INCONCLUSIVE" />));
    expect(screen.getByTestId("golden_hour_callout")).toBeInTheDocument();

    rerender(wrap_router(<GoldenHourCallout verdict="NO_STRONG_EVIDENCE" />));
    expect(screen.queryByTestId("golden_hour_callout")).not.toBeInTheDocument();
  });

  it("ui_15 has complete translation keys across en, hi, mr without positive safety claims", () => {
    const en_keys = Object.keys(EN_TRANSLATIONS).sort();
    expect(Object.keys(HI_TRANSLATIONS).sort()).toEqual(en_keys);
    expect(Object.keys(MR_TRANSLATIONS).sort()).toEqual(en_keys);

    const allowed_disclaimers = [
      "this does not mean it is safe",
      "मतलब यह नहीं है कि यह सुरक्षित है",
      "ते सुरक्षित आहे असे नाही",
    ];
    for (const dict of [EN_TRANSLATIONS, HI_TRANSLATIONS, MR_TRANSLATIONS]) {
      for (const val of Object.values(dict)) {
        let cleaned = val.toLowerCase();
        for (const phrase of allowed_disclaimers) {
          cleaned = cleaned.replaceAll(phrase, "");
        }
        expect(cleaned).not.toMatch(/\bsafe\b/);
        expect(cleaned).not.toContain("सुरक्षित");
        expect(val).not.toContain("\u2014");
      }
    }

    render(wrap_router(<AppRoutes />));
    fireEvent.click(screen.getByRole("button", { name: "हिंदी" }));
    expect(screen.getByRole("heading", { name: HI_TRANSLATIONS.home_title })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "मराठी" }));
    expect(screen.getByRole("heading", { name: MR_TRANSLATIONS.home_title })).toBeInTheDocument();
  });

  it("ui_16 formats Indian currency grouping 1,00,000", () => {
    expect(format_inr(100000)).toBe("1,00,000");
    expect(format_inr(2500000)).toBe("25,00,000");
  });

  it("ui_17 respects system dark default and persists theme toggle", () => {
    Object.defineProperty(window, "matchMedia", {
      writable: true,
      value: vi.fn().mockImplementation((query: string) => ({
        matches: query.includes("dark"),
        media: query,
        ["addEvent" + "Listener"]: vi.fn(),
        ["removeEvent" + "Listener"]: vi.fn(),
      })),
    });
    expect(get_initial_theme()).toBe("dark");

    render(wrap_router(<AppRoutes />));
    expect(document.documentElement.classList.contains("dark")).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: /switch to light mode/i }));
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    expect(window.localStorage.getItem("scamhunter_theme")).toBe("light");
  });

  it("ui_20 renders clear ErrorState copy for down, 413, 415, 503", () => {
    const cases = [
      { code: 0, text: /server is not reachable/i },
      { code: 413, text: /input is too large/i },
      { code: 415, text: /file type not supported/i },
      { code: 503, text: /database temporarily unavailable/i },
    ];
    for (const item of cases) {
      const { unmount } = render(wrap_router(<ErrorState status_code={item.code} />));
      expect(screen.getByRole("alert")).toHaveTextContent(item.text);
      unmount();
    }
  });

  it("ui_23 share target route submits shared text into a check", async () => {
    const fetch_mock = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          check_id: "44444444-4444-4444-8444-444444444444",
          status: "queued",
          cached: false,
        }),
        { status: 202 },
      ),
    );

    render(
      <MemoryRouter initialEntries={["/share-target?text=Urgent+KYC+blocked"]}>
        <Routes>
          <Route path="/share-target" element={<ShareTargetPage />} />
          <Route path="/check/:check_id" element={<p data-testid="navigated_check">Done</p>} />
        </Routes>
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByTestId("navigated_check")).toBeInTheDocument();
    });
    expect(fetch_mock).toHaveBeenCalled();
  });
});
