import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { HashBadge } from "../components/hash_badge";
import { PackForm } from "../components/pack_form";
import { i18n } from "../i18n";
import { HistoryPage } from "../pages/history_page";
import { VerifyPage } from "../pages/verify_page";
import {
  clear_history_entries,
  list_history_entries,
  save_history_entry,
} from "../utils/history_db";

function wrap_router(node: React.ReactNode) {
  return <MemoryRouter>{node}</MemoryRouter>;
}

describe("Release 4 Pack, Verify, and History UI", () => {
  beforeEach(async () => {
    window.localStorage.clear();
    await clear_history_entries();
    await i18n.changeLanguage("en");
    vi.restoreAllMocks();
  });

  it("ui_11 validates PackForm fields matching backend limits", () => {
    render(
      wrap_router(
        <PackForm check_id="11111111-1111-4111-8111-111111111111" default_language="en" />,
      ),
    );

    fireEvent.change(screen.getByLabelText(/amount lost/i), { target: { value: "0" } });
    fireEvent.click(screen.getByRole("button", { name: /generate 1930 pdf pack/i }));
    expect(screen.getByTestId("pack_form_error")).toHaveTextContent(/greater than 0/i);

    fireEvent.change(screen.getByLabelText(/amount lost/i), { target: { value: "12000" } });
    fireEvent.change(screen.getByLabelText(/12-digit utr/i), { target: { value: "12345" } });
    fireEvent.click(screen.getByRole("button", { name: /generate 1930 pdf pack/i }));
    expect(screen.getByTestId("pack_form_error")).toHaveTextContent(/12 digits/i);

    fireEvent.change(screen.getByLabelText(/12-digit utr/i), {
      target: { value: "123456789012" },
    });
    const future = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString().slice(0, 16);
    fireEvent.change(screen.getByLabelText(/transaction date/i), { target: { value: future } });
    fireEvent.click(screen.getByRole("button", { name: /generate 1930 pdf pack/i }));
    expect(screen.getByTestId("pack_form_error")).toHaveTextContent(/future/i);
  });

  it("ui_12 preserves entered values on network error and succeeds on retry", async () => {
    const sample_hash = "a".repeat(64);
    const fetch_mock = vi
      .spyOn(globalThis, "fetch")
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            pack_id: "22222222-2222-4222-8222-222222222222",
            case_id: "SH-ABCD1234",
            manifest_sha256: sample_hash,
            pdf_sha256: "b".repeat(64),
            download_url: "/api/packs/22222222-2222-4222-8222-222222222222.pdf",
            complaint_text: "Case SH-ABCD1234 UTR 123456789012",
            created_at: "2026-12-14T12:00:00Z",
          }),
          { status: 200 },
        ),
      );

    render(
      wrap_router(
        <PackForm check_id="11111111-1111-4111-8111-111111111111" default_language="en" />,
      ),
    );

    const amount_input = screen.getByLabelText(/amount lost/i) as HTMLInputElement;
    const utr_input = screen.getByLabelText(/12-digit utr/i) as HTMLInputElement;
    const bank_input = screen.getByLabelText(/bank or payment app/i) as HTMLInputElement;
    const suspect_input = screen.getByLabelText(/suspect number/i) as HTMLInputElement;
    const desc_input = screen.getByLabelText(/what happened/i) as HTMLTextAreaElement;

    fireEvent.change(amount_input, { target: { value: "5000" } });
    fireEvent.change(utr_input, { target: { value: "123456789012" } });
    fireEvent.change(bank_input, { target: { value: "Fixture Bank" } });
    fireEvent.change(suspect_input, { target: { value: "bad@fixtureupi" } });
    fireEvent.change(desc_input, { target: { value: "Paid during KYC trap call" } });

    fireEvent.click(screen.getByRole("button", { name: /generate 1930 pdf pack/i }));
    await waitFor(() => {
      expect(screen.getByTestId("pack_form_error")).toHaveTextContent(/could not reach server/i);
    });
    expect(utr_input.value).toBe("123456789012");
    expect(desc_input.value).toBe("Paid during KYC trap call");

    fireEvent.click(screen.getByRole("button", { name: /generate 1930 pdf pack/i }));
    await waitFor(() => {
      expect(screen.getByTestId("pack_result_card")).toBeInTheDocument();
    });
    expect(screen.getByTestId("pack_manifest_sha256")).toHaveTextContent(sample_hash);
    expect(fetch_mock).toHaveBeenCalledTimes(2);
  });

  it("ui_13 HashBadge copies full 64-char hash", async () => {
    const write_text = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { write_text: write_text, ["writeText"]: write_text },
      configurable: true,
    });
    const full_hash = "c".repeat(64);
    render(wrap_router(<HashBadge label="Manifest SHA-256" hash={full_hash} />));

    fireEvent.click(screen.getByRole("button", { name: /copy hash/i }));
    expect(write_text).toHaveBeenCalledWith(full_hash);
    await waitFor(() => {
      expect(screen.getByText("Copied")).toBeInTheDocument();
    });
  });

  it("ui_14 VerifyPage displays match, modified, and unknown states", async () => {
    const fetch_mock = vi.spyOn(globalThis, "fetch");
    for (const status of ["match", "modified", "unknown"] as const) {
      fetch_mock.mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            status,
            pack_id: status === "unknown" ? null : "22222222-2222-4222-8222-222222222222",
            case_id: status === "unknown" ? null : "SH-CAFE9001",
            manifest_sha256: status === "unknown" ? null : "d".repeat(64),
            expected_pdf_sha256: status === "unknown" ? null : "e".repeat(64),
            pdf_sha256: "f".repeat(64),
            warnings:
              status === "modified"
                ? ["PDF producer 'iLovePDF' differs from ReportLab builder."]
                : [],
          }),
          { status: 200 },
        ),
      );
    }

    render(wrap_router(<VerifyPage />));
    const input = screen.getByTestId("verify_pdf_input");
    const sample_pdf = new File(["%PDF-1.4\n"], "pack.pdf", { type: "application/pdf" });

    fireEvent.change(input, { target: { files: [sample_pdf] } });
    await waitFor(() => {
      expect(screen.getByTestId("verify_result_card")).toHaveAttribute(
        "data-verify-status",
        "match",
      );
    });

    fireEvent.change(input, { target: { files: [sample_pdf] } });
    await waitFor(() => {
      expect(screen.getByTestId("verify_result_card")).toHaveAttribute(
        "data-verify-status",
        "modified",
      );
    });
    expect(screen.getByTestId("verify_warnings_list")).toHaveTextContent("iLovePDF");

    fireEvent.change(input, { target: { files: [sample_pdf] } });
    await waitFor(() => {
      expect(screen.getByTestId("verify_result_card")).toHaveAttribute(
        "data-verify-status",
        "unknown",
      );
    });
  });

  it("ui_18_ui_21 HistoryPage lists saved entries and clears them cleanly", async () => {
    await save_history_entry({
      check_id: "33333333-3333-4333-8333-333333333333",
      verdict: "SUSPICIOUS",
      summary: "Warning signs found",
      input_kind: "apk",
      created_at: "2026-12-14T10:00:00Z",
      pack_case_id: "SH-12345678",
      pack_download_url: "/api/packs/33333333-3333-4333-8333-333333333333.pdf",
    });

    render(wrap_router(<HistoryPage />));
    await waitFor(() => {
      expect(screen.getByTestId("history_list")).toHaveTextContent("Warning signs found");
    });

    fireEvent.click(screen.getByTestId("history_clear_btn"));
    await waitFor(() => {
      expect(screen.getByTestId("history_empty_state")).toBeInTheDocument();
    });
    expect(await list_history_entries()).toHaveLength(0);
  });
});
