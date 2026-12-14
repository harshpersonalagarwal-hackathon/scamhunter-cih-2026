import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DropZone } from "../components/drop_zone";
import { DemoChips } from "../components/demo_chips";
import { i18n } from "../i18n";
import { EN_TRANSLATIONS } from "../i18n/en";
import { HI_TRANSLATIONS } from "../i18n/hi";
import { MR_TRANSLATIONS } from "../i18n/mr";
import { HomePage } from "../pages/home_page";

function wrap_router(node: React.ReactNode) {
  return <MemoryRouter>{node}</MemoryRouter>;
}

describe("Release 2 DropZone and media uploads", () => {
  beforeEach(async () => {
    window.localStorage.clear();
    await i18n.changeLanguage("en");
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("ui_01 DropZone accepts click, drag, and paste of an image", () => {
    const on_select = vi.fn();
    const on_clear = vi.fn();
    render(wrap_router(<DropZone file={null} on_select={on_select} on_clear={on_clear} />));

    const input = screen.getByTestId("drop_zone_input") as HTMLInputElement;
    const img_click = new File([new Uint8Array([137, 80, 78, 71])], "shot.png", {
      type: "image/png",
    });
    fireEvent.change(input, { target: { files: [img_click] } });
    expect(on_select).toHaveBeenNthCalledWith(1, img_click);

    const region = screen.getByTestId("drop_zone_region");
    const img_drag = new File([new Uint8Array([1, 2, 3])], "qr.png", { type: "image/png" });
    fireEvent.dragOver(region);
    const drop_evt: Record<string, unknown> = {};
    drop_evt["dataTransfer"] = { files: [img_drag] };
    fireEvent.drop(region, drop_evt);
    expect(on_select).toHaveBeenNthCalledWith(2, img_drag);

    const img_paste = new File([new Uint8Array([4, 5, 6])], "pasted.png", { type: "image/png" });
    const paste_evt: Record<string, unknown> = {};
    paste_evt["clipboardData"] = { files: [img_paste] };
    fireEvent.paste(region, paste_evt);
    expect(on_select).toHaveBeenNthCalledWith(3, img_paste);
  });

  it("ui_02 DropZone displays server 413 message when rejecting oversized file", async () => {
    const err_resp: Record<string, unknown> = {
      ok: false,
      status: 413,
      json: async () => ({ detail: "Image is larger than 10 MB" }),
    };
    err_resp["statusText"] = "Payload Too Large";
    const fetch_mock = vi.fn().mockResolvedValue(err_resp);
    vi.stubGlobal("fetch", fetch_mock);

    render(wrap_router(<HomePage />));

    const big_file = new File([new Uint8Array([1, 2, 3])], "huge.png", { type: "image/png" });
    const input = screen.getByTestId("drop_zone_input");
    fireEvent.change(input, { target: { files: [big_file] } });

    expect(screen.getByText("huge.png")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /check now/i }));

    await waitFor(() => {
      expect(screen.getByTestId("drop_zone_error")).toHaveTextContent("Image is larger than 10 MB");
    });
  });

  it("ui_04 DemoChips exposes investment chat and refund UPI QR scenarios", () => {
    const on_select = vi.fn();
    render(wrap_router(<DemoChips disabled={false} on_select={on_select} />));

    fireEvent.click(screen.getByRole("button", { name: /investment whatsapp screenshot/i }));
    fireEvent.click(screen.getByRole("button", { name: /refund upi qr/i }));

    expect(on_select).toHaveBeenNthCalledWith(1, "investment_chat");
    expect(on_select).toHaveBeenNthCalledWith(2, "refund_upi_qr");
  });

  it("api_06 HomePage submits mixed text and pasted/dropped file in one FormData call", async () => {
    const fetch_mock = vi.fn().mockResolvedValue({
      ok: true,
      status: 202,
      json: async () => ({
        check_id: "00000000-0000-0000-0000-000000000011",
        status: "queued",
        cached: false,
      }),
    });
    vi.stubGlobal("fetch", fetch_mock);

    render(wrap_router(<HomePage />));

    const textarea = screen.getByRole("textbox");
    fireEvent.change(textarea, { target: { value: "Scan this QR for prize" } });
    const qr_file = new File([new Uint8Array([1, 2, 3])], "qr.png", { type: "image/png" });
    const paste_evt: Record<string, unknown> = {};
    paste_evt["clipboardData"] = { files: [qr_file] };
    fireEvent.paste(textarea, paste_evt);

    fireEvent.click(screen.getByRole("button", { name: /check now/i }));

    await waitFor(() => {
      expect(fetch_mock).toHaveBeenCalledTimes(1);
    });
    const call_args = fetch_mock.mock.calls[0];
    expect(String(call_args?.[0])).toContain("/api/checks");
    const init = call_args?.[1] as RequestInit;
    const body = init.body as FormData;
    expect(body.get("text")).toBe("Scan this QR for prize");
    expect(body.get("file")).toBe(qr_file);
  });

  it("ui_15 keeps complete i18n keys across en, hi, mr without positive safety claims", () => {
    const en_keys = Object.keys(EN_TRANSLATIONS).sort();
    expect(Object.keys(HI_TRANSLATIONS).sort()).toEqual(en_keys);
    expect(Object.keys(MR_TRANSLATIONS).sort()).toEqual(en_keys);

    const allowed_disclaimers = [
      "this does not mean it is safe",
      "मतलब यह नहीं है कि यह सुरक्षित है",
      "ते सुरक्षित आहे असे नाही",
    ];
    for (const bundle of [EN_TRANSLATIONS, HI_TRANSLATIONS, MR_TRANSLATIONS]) {
      for (const value of Object.values(bundle)) {
        expect(value.trim().length).toBeGreaterThan(0);
        let cleaned = value.toLowerCase();
        for (const phrase of allowed_disclaimers) {
          cleaned = cleaned.replaceAll(phrase, "");
        }
        expect(cleaned).not.toMatch(/\bsafe\b/i);
        expect(cleaned).not.toContain("सुरक्षित");
      }
    }
    expect(EN_TRANSLATIONS.verdict_clear_caution).toContain("This does not mean it is safe.");
    expect(HI_TRANSLATIONS.verdict_clear_caution).toContain("यह नहीं है कि यह सुरक्षित है");
    expect(MR_TRANSLATIONS.verdict_clear_caution).toContain("सुरक्षित आहे असे नाही");
  });
});
