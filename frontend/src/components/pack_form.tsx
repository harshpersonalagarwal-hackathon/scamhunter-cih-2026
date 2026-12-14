import { Check, Copy, Download, ExternalLink, PhoneCall, ShieldCheck } from "lucide-react";
import { type FormEvent, useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { ApiError, api_url, create_pack } from "../api/client";
import type { PackCreateResponse, UiLanguage } from "../api/types";
import { format_inr } from "../utils/format_inr";
import { HashBadge } from "./hash_badge";

export interface PackFormProps {
  check_id: string;
  default_language: UiLanguage;
  on_created?: (pack: PackCreateResponse) => void;
}

function default_local_datetime(): string {
  const dt = new Date(Date.now() - 10 * 60 * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
}

export function PackForm({ check_id, default_language, on_created }: PackFormProps) {
  const { t } = useTranslation();
  const base_id = useId();

  const [amount_str, set_amount_str] = useState("");
  const [utr, set_utr] = useState("");
  const [incident_time, set_incident_time] = useState(default_local_datetime);
  const [bank_or_app, set_bank_or_app] = useState("");
  const [suspect_identifier, set_suspect_identifier] = useState("");
  const [description, set_description] = useState("");
  const [language, set_language] = useState<UiLanguage>(default_language);
  const [screenshots, set_screenshots] = useState<File[]>([]);
  const [field_error, set_field_error] = useState<string | null>(null);
  const [submit_error, set_submit_error] = useState<string | null>(null);
  const [submitting, set_submitting] = useState(false);
  const [result, set_result] = useState<PackCreateResponse | null>(null);
  const [copied_complaint, set_copied_complaint] = useState(false);

  const validate_inputs = (): number | null => {
    const num = Number(amount_str);
    if (!amount_str.trim() || Number.isNaN(num) || num <= 0) {
      set_field_error(t("pack_err_amount"));
      return null;
    }
    if (!/^\d{12}$/.test(utr.trim())) {
      set_field_error(t("pack_err_utr"));
      return null;
    }
    const parsed_dt = new Date(incident_time);
    if (!incident_time || Number.isNaN(parsed_dt.getTime()) || parsed_dt.getTime() > Date.now()) {
      set_field_error(t("pack_err_time_future"));
      return null;
    }
    if (!bank_or_app.trim() || bank_or_app.trim().length > 120) {
      set_field_error(t("pack_err_bank"));
      return null;
    }
    if (!suspect_identifier.trim() || suspect_identifier.trim().length > 160) {
      set_field_error(t("pack_err_suspect"));
      return null;
    }
    const desc_len = description.trim().length;
    if (desc_len === 0 || desc_len > 2000) {
      set_field_error(t("pack_err_description"));
      return null;
    }
    if (screenshots.length > 10) {
      set_field_error(t("pack_err_screenshots"));
      return null;
    }
    set_field_error(null);
    return num;
  };

  const handle_submit = async (evt: FormEvent) => {
    evt.preventDefault();
    const valid_amount = validate_inputs();
    if (valid_amount === null) {
      return;
    }

    set_submitting(true);
    set_submit_error(null);
    try {
      const iso_time = new Date(incident_time).toISOString();
      const created = await create_pack(
        {
          check_id,
          amount_inr: valid_amount,
          utr: utr.trim(),
          incident_time: iso_time,
          bank_or_app: bank_or_app.trim(),
          suspect_identifier: suspect_identifier.trim(),
          description: description.trim(),
          language,
        },
        screenshots,
      );
      set_result(created);
      on_created?.(created);
    } catch (err) {
      if (err instanceof ApiError) {
        set_submit_error(
          err.status_code === 0 ? t("pack_err_network") : err.message || t("pack_err_network"),
        );
      } else {
        set_submit_error(t("pack_err_network"));
      }
    } finally {
      set_submitting(false);
    }
  };

  const handle_copy_complaint = async () => {
    if (!result) {
      return;
    }
    try {
      await navigator.clipboard?.writeText(result.complaint_text);
      set_copied_complaint(true);
      setTimeout(() => set_copied_complaint(false), 1800);
    } catch {
      set_copied_complaint(false);
    }
  };

  if (result) {
    return (
      <section
        data-testid="pack_result_card"
        className="space-y-4 rounded-2xl border border-line bg-surface p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <p className="font-mono text-xs font-medium text-brand-700">{result.case_id}</p>
            <h3 className="font-heading text-lg font-bold text-ink">{t("pack_ready_title")}</h3>
          </div>
          <span className="font-mono text-xs text-muted">
            {t("pack_amount_preview", { amount: format_inr(Number(amount_str || 0)) })}
          </span>
        </div>

        <div className="flex flex-wrap gap-2.5">
          <a
            href={api_url(result.download_url)}
            download={`${result.case_id}.pdf`}
            data-testid="pack_download_btn"
            className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-action px-4 py-2 text-sm font-semibold text-action-fg hover:bg-action-hover"
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            {t("pack_download_pdf")}
          </a>

          <button
            type="button"
            onClick={() => void handle_copy_complaint()}
            className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-line bg-canvas px-4 py-2 text-sm font-semibold text-ink hover:border-brand-700"
          >
            {copied_complaint ? (
              <Check className="h-4 w-4 text-brand-700" aria-hidden="true" />
            ) : (
              <Copy className="h-4 w-4 text-brand-700" aria-hidden="true" />
            )}
            {copied_complaint ? t("pack_complaint_copied") : t("pack_copy_complaint")}
          </button>

          <a
            href="tel:1930"
            className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-line bg-canvas px-4 py-2 text-sm font-semibold text-ink hover:border-action"
          >
            <PhoneCall className="h-4 w-4 text-action" aria-hidden="true" />
            {t("golden_hour_call_cta")}
          </a>

          <a
            href="https://cybercrime.gov.in"
            target="_blank"
            rel="noreferrer"
            className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-line bg-canvas px-4 py-2 text-sm font-semibold text-ink hover:border-brand-700"
          >
            <ExternalLink className="h-4 w-4 text-brand-700" aria-hidden="true" />
            {t("golden_hour_portal_cta")}
          </a>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <HashBadge
            label={t("pack_manifest_hash_label")}
            hash={result.manifest_sha256}
            test_id="pack_manifest_sha256"
          />
          <HashBadge
            label={t("pack_pdf_hash_label")}
            hash={result.pdf_sha256}
            test_id="pack_pdf_sha256"
          />
        </div>

        <div>
          <Link
            to="/verify"
            className="inline-flex min-h-[44px] items-center gap-2 text-sm font-semibold text-brand-700 underline underline-offset-4"
          >
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            {t("pack_verify_link")}
          </Link>
        </div>
      </section>
    );
  }

  return (
    <form
      onSubmit={(evt) => void handle_submit(evt)}
      noValidate
      data-testid="pack_form"
      className="space-y-4 rounded-2xl border border-line bg-surface p-6"
    >
      <div>
        <h3 className="font-heading text-lg font-bold text-ink">{t("pack_form_title")}</h3>
        <p className="mt-1 text-sm text-muted">{t("pack_form_subtitle")}</p>
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label htmlFor={`${base_id}-amount`} className="block text-sm font-semibold text-ink">
            {t("pack_field_amount")}
          </label>
          <input
            id={`${base_id}-amount`}
            type="number"
            min="1"
            step="any"
            value={amount_str}
            onChange={(evt) => set_amount_str(evt.target.value)}
            placeholder="25000"
            className="mt-1.5 min-h-[44px] w-full rounded-xl border border-line bg-canvas px-3 py-2 text-sm text-ink"
          />
        </div>

        <div>
          <label htmlFor={`${base_id}-utr`} className="block text-sm font-semibold text-ink">
            {t("pack_field_utr")}
          </label>
          <input
            id={`${base_id}-utr`}
            type="text"
            inputMode="numeric"
            maxLength={12}
            value={utr}
            onChange={(evt) => set_utr(evt.target.value)}
            placeholder="123456789012"
            className="mt-1.5 min-h-[44px] w-full rounded-xl border border-line bg-canvas px-3 py-2 font-mono text-sm text-ink"
          />
        </div>

        <div>
          <label htmlFor={`${base_id}-time`} className="block text-sm font-semibold text-ink">
            {t("pack_field_time")}
          </label>
          <input
            id={`${base_id}-time`}
            type="datetime-local"
            value={incident_time}
            onChange={(evt) => set_incident_time(evt.target.value)}
            className="mt-1.5 min-h-[44px] w-full rounded-xl border border-line bg-canvas px-3 py-2 text-sm text-ink"
          />
        </div>

        <div>
          <label htmlFor={`${base_id}-lang`} className="block text-sm font-semibold text-ink">
            {t("pack_field_lang")}
          </label>
          <select
            id={`${base_id}-lang`}
            value={language}
            onChange={(evt) => set_language(evt.target.value as UiLanguage)}
            className="mt-1.5 min-h-[44px] w-full rounded-xl border border-line bg-canvas px-3 py-2 text-sm text-ink"
          >
            <option value="en">English PDF</option>
            <option value="hi">हिंदी पीडीएफ (Hindi)</option>
            <option value="mr">मराठी पीडीएफ (Marathi)</option>
          </select>
        </div>

        <div>
          <label htmlFor={`${base_id}-bank`} className="block text-sm font-semibold text-ink">
            {t("pack_field_bank")}
          </label>
          <input
            id={`${base_id}-bank`}
            type="text"
            maxLength={120}
            value={bank_or_app}
            onChange={(evt) => set_bank_or_app(evt.target.value)}
            placeholder="SBI / GPay / PhonePe"
            className="mt-1.5 min-h-[44px] w-full rounded-xl border border-line bg-canvas px-3 py-2 text-sm text-ink"
          />
        </div>

        <div>
          <label htmlFor={`${base_id}-suspect`} className="block text-sm font-semibold text-ink">
            {t("pack_field_suspect")}
          </label>
          <input
            id={`${base_id}-suspect`}
            type="text"
            maxLength={160}
            value={suspect_identifier}
            onChange={(evt) => set_suspect_identifier(evt.target.value)}
            placeholder="fraud@okaxis or +91..."
            className="mt-1.5 min-h-[44px] w-full rounded-xl border border-line bg-canvas px-3 py-2 text-sm text-ink"
          />
        </div>
      </div>

      <div>
        <label htmlFor={`${base_id}-desc`} className="block text-sm font-semibold text-ink">
          {t("pack_field_description")}
        </label>
        <textarea
          id={`${base_id}-desc`}
          rows={3}
          maxLength={2000}
          value={description}
          onChange={(evt) => set_description(evt.target.value)}
          placeholder={t("pack_field_description_placeholder")}
          className="mt-1.5 w-full rounded-xl border border-line bg-canvas p-3 text-sm text-ink"
        />
      </div>

      <div>
        <label htmlFor={`${base_id}-shots`} className="block text-sm font-semibold text-ink">
          {t("pack_field_screenshots")}
        </label>
        <input
          id={`${base_id}-shots`}
          type="file"
          multiple
          accept="image/png,image/jpeg,image/webp,image/heic,image/heif"
          onChange={(evt) => set_screenshots(Array.from(evt.target.files ?? []).slice(0, 10))}
          className="mt-1.5 block w-full text-xs text-muted"
        />
      </div>

      {(field_error || submit_error) && (
        <p
          role="alert"
          data-testid="pack_form_error"
          className="text-sm font-medium text-verdict-suspicious-fg"
        >
          {field_error || submit_error}
        </p>
      )}

      <button
        type="submit"
        disabled={submitting}
        className="inline-flex min-h-[44px] items-center justify-center rounded-xl bg-action px-5 py-2.5 text-sm font-semibold text-action-fg hover:bg-action-hover disabled:opacity-60"
      >
        {submitting ? t("pack_submitting") : t("pack_submit")}
      </button>
    </form>
  );
}
