import type {
  CheckCreateResponse,
  CheckResultResponse,
  DemoScenarioOut,
  HealthResponse,
  PackCreateInput,
  PackCreateResponse,
  PackVerifyResponse,
  UiLanguage,
} from "./types";

const RAW_BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? "";
export const API_BASE = RAW_BASE.replace(/\/+$/, "");

export class ApiError extends Error {
  status_code: number;

  constructor(status_code: number, message: string) {
    super(message);
    this.status_code = status_code;
  }
}

export function api_url(path: string): string {
  const clean_path = path.startsWith("/") ? path : `/${path}`;
  return `${API_BASE}${clean_path}`;
}

async function parse_error(resp: Response): Promise<never> {
  let detail = resp.statusText || "Request failed";
  try {
    const body = (await resp.json()) as { detail?: unknown };
    if (typeof body.detail === "string" && body.detail.trim()) {
      detail = body.detail;
    }
  } catch {
    // Non-JSON error body
  }
  throw new ApiError(resp.status, detail);
}

async function safe_fetch(
  path: string,
  init: RequestInit,
  on_slow?: () => void,
): Promise<Response> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  if (on_slow) {
    timer = setTimeout(on_slow, 2000);
  }
  try {
    return await fetch(api_url(path), init);
  } catch {
    throw new ApiError(0, "network_unreachable");
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
  }
}

export interface CreateCheckInput {
  text?: string;
  file?: File | null;
  lang: UiLanguage;
}

export async function create_check(
  input: CreateCheckInput,
  on_slow?: () => void,
): Promise<CheckCreateResponse> {
  const form = new FormData();
  if (input.text && input.text.trim()) {
    form.append("text", input.text);
  }
  if (input.file) {
    form.append("file", input.file);
  }
  form.append("lang", input.lang);
  const resp = await safe_fetch("/api/checks", { method: "POST", body: form }, on_slow);
  if (!resp.ok) {
    return parse_error(resp);
  }
  return (await resp.json()) as CheckCreateResponse;
}

export async function create_text_check(
  text: string,
  lang: UiLanguage,
  on_slow?: () => void,
): Promise<CheckCreateResponse> {
  return create_check({ text, lang }, on_slow);
}

export async function start_demo_scenario(
  name: string,
  lang: UiLanguage,
  on_slow?: () => void,
): Promise<CheckCreateResponse> {
  const resp = await safe_fetch(
    `/api/demo/scenarios/${encodeURIComponent(name)}?lang=${encodeURIComponent(lang)}`,
    { method: "POST" },
    on_slow,
  );
  if (!resp.ok) {
    return parse_error(resp);
  }
  return (await resp.json()) as CheckCreateResponse;
}

export async function fetch_check_result(
  check_id: string,
  on_slow?: () => void,
  lang?: UiLanguage,
): Promise<CheckResultResponse> {
  const query = lang ? `?lang=${encodeURIComponent(lang)}` : "";
  const resp = await safe_fetch(`/api/checks/${encodeURIComponent(check_id)}${query}`, {}, on_slow);
  if (!resp.ok) {
    return parse_error(resp);
  }
  return (await resp.json()) as CheckResultResponse;
}

export async function fetch_demo_scenarios(): Promise<DemoScenarioOut[]> {
  const resp = await safe_fetch("/api/demo/scenarios", {});
  if (!resp.ok) {
    return parse_error(resp);
  }
  return (await resp.json()) as DemoScenarioOut[];
}

export async function fetch_health(): Promise<HealthResponse> {
  const resp = await safe_fetch("/api/health", {});
  if (!resp.ok) {
    return parse_error(resp);
  }
  return (await resp.json()) as HealthResponse;
}

export async function create_pack(
  input: PackCreateInput,
  screenshots: File[] = [],
  on_slow?: () => void,
): Promise<PackCreateResponse> {
  let resp: Response;
  if (screenshots.length > 0) {
    const form = new FormData();
    form.append("check_id", input.check_id);
    form.append("amount_inr", String(input.amount_inr));
    form.append("utr", input.utr);
    form.append("incident_time", input.incident_time);
    form.append("bank_or_app", input.bank_or_app);
    form.append("suspect_identifier", input.suspect_identifier);
    form.append("description", input.description);
    form.append("language", input.language);
    for (const file of screenshots) {
      form.append("screenshots", file);
    }
    resp = await safe_fetch("/api/packs", { method: "POST", body: form }, on_slow);
  } else {
    resp = await safe_fetch(
      "/api/packs",
      {
        method: "POST",
        headers: { ["Content-Type"]: "application/json" },
        body: JSON.stringify(input),
      },
      on_slow,
    );
  }
  if (!resp.ok) {
    return parse_error(resp);
  }
  return (await resp.json()) as PackCreateResponse;
}

export async function verify_pack_pdf(
  file: File,
  on_slow?: () => void,
): Promise<PackVerifyResponse> {
  const form = new FormData();
  form.append("file", file);
  const resp = await safe_fetch("/api/packs/verify", { method: "POST", body: form }, on_slow);
  if (!resp.ok) {
    return parse_error(resp);
  }
  return (await resp.json()) as PackVerifyResponse;
}
