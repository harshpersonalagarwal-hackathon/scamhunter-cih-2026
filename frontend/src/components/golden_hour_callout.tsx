import { PhoneCall } from "lucide-react";
import { useTranslation } from "react-i18next";

import type { Verdict } from "../api/types";

export interface GoldenHourCalloutProps {
  verdict: Verdict;
  pack_open?: boolean;
  on_toggle_pack?: () => void;
}

export function GoldenHourCallout({
  verdict,
  pack_open = false,
  on_toggle_pack,
}: GoldenHourCalloutProps) {
  const { t } = useTranslation();
  if (verdict !== "SUSPICIOUS" && verdict !== "INCONCLUSIVE") {
    return null;
  }

  return (
    <aside
      data-testid="golden_hour_callout"
      className="rounded-2xl border border-action bg-action-tint p-6"
    >
      <div className="flex items-start gap-3">
        <PhoneCall
          className="mt-0.5 h-6 w-6 shrink-0 text-action"
          strokeWidth={1.75}
          aria-hidden="true"
        />
        <div className="flex-1">
          <h2 className="font-heading text-lg font-bold text-ink">{t("golden_hour_title")}</h2>
          <p className="mt-1 text-sm text-body">{t("golden_hour_body")}</p>
          <div className="mt-4 flex flex-wrap gap-3">
            {on_toggle_pack && (
              <button
                type="button"
                data-testid="toggle_pack_form_btn"
                aria-expanded={pack_open}
                onClick={on_toggle_pack}
                className="inline-flex min-h-[44px] items-center rounded-xl bg-action px-4 py-2 text-sm font-semibold text-action-fg transition-colors hover:bg-action-hover"
              >
                {t("pack_build_cta")}
              </button>
            )}
            <a
              href="tel:1930"
              className="inline-flex min-h-[44px] items-center rounded-xl border border-action bg-surface px-4 py-2 text-sm font-semibold text-ink transition-colors hover:bg-action-tint"
            >
              {t("golden_hour_call_cta")}
            </a>
            <a
              href="https://cybercrime.gov.in"
              target="_blank"
              rel="noreferrer"
              className="inline-flex min-h-[44px] items-center rounded-xl border border-line bg-surface px-4 py-2 text-sm font-semibold text-ink transition-colors hover:border-action"
            >
              {t("golden_hour_portal_cta")}
            </a>
          </div>
        </div>
      </div>
    </aside>
  );
}
