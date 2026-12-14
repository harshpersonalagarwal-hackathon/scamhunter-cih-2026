import { AlertTriangle, CheckCircle2, FileSearch, HelpCircle } from "lucide-react";
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";

import { ApiError, verify_pack_pdf } from "../api/client";
import type { PackVerifyResponse } from "../api/types";
import { HashBadge } from "../components/hash_badge";

export function VerifyPage() {
  const { t } = useTranslation();
  const input_id = useId();
  const [selected_file, set_selected_file] = useState<File | null>(null);
  const [verifying, set_verifying] = useState(false);
  const [result, set_result] = useState<PackVerifyResponse | null>(null);
  const [error_msg, set_error_msg] = useState<string | null>(null);

  const handle_file_change = async (picked: File | null) => {
    set_selected_file(picked);
    set_result(null);
    set_error_msg(null);
    if (!picked) {
      return;
    }
    set_verifying(true);
    try {
      const resp = await verify_pack_pdf(picked);
      set_result(resp);
    } catch (err) {
      if (err instanceof ApiError && err.message) {
        set_error_msg(err.message);
      } else {
        set_error_msg(t("verify_error_generic"));
      }
    } finally {
      set_verifying(false);
    }
  };

  return (
    <div className="mx-auto max-w-[780px] space-y-6">
      <section className="rounded-2xl border border-line bg-surface p-6">
        <h1 className="font-heading text-2xl font-extrabold text-ink">{t("verify_title")}</h1>
        <p className="mt-1.5 text-sm text-body">{t("verify_subtitle")}</p>

        <div className="mt-5 rounded-xl border border-dashed border-line bg-canvas p-5">
          <label
            htmlFor={input_id}
            className="inline-flex min-h-[44px] cursor-pointer items-center gap-2 rounded-xl bg-action px-4 py-2.5 text-sm font-semibold text-action-fg transition-colors hover:bg-action-hover"
          >
            <FileSearch className="h-4 w-4" aria-hidden="true" />
            {t("verify_choose_pdf")}
          </label>
          <input
            id={input_id}
            data-testid="verify_pdf_input"
            type="file"
            accept="application/pdf,.pdf"
            onChange={(evt) => void handle_file_change(evt.target.files?.[0] ?? null)}
            className="sr-only"
          />
          {selected_file && (
            <p className="mt-2.5 font-mono text-xs text-muted">{selected_file.name}</p>
          )}
        </div>

        {verifying && <p className="mt-4 text-sm font-medium text-muted">{t("verify_checking")}</p>}

        {error_msg && (
          <p role="alert" className="mt-4 text-sm font-medium text-verdict-suspicious-fg">
            {error_msg}
          </p>
        )}
      </section>

      {result && (
        <section
          role="status"
          data-testid="verify_result_card"
          data-verify-status={result.status}
          className={`space-y-4 rounded-2xl border p-6 ${
            result.status === "match"
              ? "border-brand-700 bg-brand-100 text-brand-900"
              : result.status === "modified"
                ? "border-verdict-suspicious-border bg-verdict-suspicious-bg text-verdict-suspicious-fg"
                : "border-verdict-inconclusive-border bg-verdict-inconclusive-bg text-verdict-inconclusive-fg"
          }`}
        >
          <div className="flex items-start gap-3">
            {result.status === "match" ? (
              <CheckCircle2 className="mt-0.5 h-6 w-6 shrink-0" aria-hidden="true" />
            ) : result.status === "modified" ? (
              <AlertTriangle className="mt-0.5 h-6 w-6 shrink-0" aria-hidden="true" />
            ) : (
              <HelpCircle className="mt-0.5 h-6 w-6 shrink-0" aria-hidden="true" />
            )}
            <div>
              <p className="font-mono text-xs font-semibold uppercase">{result.status}</p>
              <h2 className="mt-0.5 font-heading text-xl font-bold text-ink">
                {result.status === "match"
                  ? t("verify_status_match_title")
                  : result.status === "modified"
                    ? t("verify_status_modified_title")
                    : t("verify_status_unknown_title")}
              </h2>
              <p className="mt-1 text-sm text-body">
                {result.status === "match"
                  ? t("verify_status_match_body", { case_id: result.case_id ?? "" })
                  : result.status === "modified"
                    ? result.case_id
                      ? t("verify_status_modified_body", { case_id: result.case_id })
                      : t("verify_status_modified_generic_body")
                    : t("verify_status_unknown_body")}
              </p>
            </div>
          </div>

          {result.warnings && result.warnings.length > 0 && (
            <div
              data-testid="verify_warnings_list"
              className="rounded-xl border border-verdict-suspicious-border bg-surface p-4 text-ink"
            >
              <p className="text-xs font-bold uppercase tracking-wide text-verdict-suspicious-fg">
                {t("verify_warnings_title")}
              </p>
              <ul className="mt-2 list-disc space-y-1.5 pl-5 text-sm text-body">
                {result.warnings.map((warning) => (
                  <li key={warning}>{warning}</li>
                ))}
              </ul>
            </div>
          )}

          <HashBadge
            label={t("verify_uploaded_sha")}
            hash={result.pdf_sha256}
            test_id="verify_pdf_sha256"
          />
          {result.manifest_sha256 && (
            <HashBadge label={t("pack_manifest_hash_label")} hash={result.manifest_sha256} />
          )}
        </section>
      )}
    </div>
  );
}
