import { ChevronDown, ChevronUp } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import type { EvidenceOut } from "../api/types";

export interface EvidenceListProps {
  reasons: string[];
  checked: string[];
  evidence_items: EvidenceOut[];
}

export function EvidenceList({ reasons, checked, evidence_items }: EvidenceListProps) {
  const { t } = useTranslation();
  const [expanded_indices, set_expanded_indices] = useState<Record<number, boolean>>({});

  const toggle_item = (idx: number) => {
    set_expanded_indices((prev) => ({
      ...prev,
      [idx]: !prev[idx],
    }));
  };

  return (
    <section className="space-y-6 rounded-2xl border border-line bg-surface p-6">
      {reasons.length > 0 && (
        <div>
          <h2 className="font-heading text-lg font-bold text-ink">{t("reasons_heading")}</h2>
          <ul className="mt-3 list-disc space-y-2 pl-5 text-sm text-body">
            {reasons.map((reason) => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
        </div>
      )}

      {evidence_items.length > 0 && (
        <div>
          <h2 className="font-heading text-lg font-bold text-ink">{t("evidence_heading")}</h2>
          <div className="mt-3 space-y-2.5">
            {evidence_items.map((item, idx) => {
              const is_open = Boolean(expanded_indices[idx]);
              return (
                <div
                  key={`${item.rule_hint ?? item.kind}-${idx}`}
                  className="rounded-xl border border-line bg-canvas p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        data-testid="evidence_source_tag"
                        className="rounded-md bg-brand-100 px-2 py-0.5 font-mono text-xs font-medium text-brand-900"
                      >
                        {item.source}
                      </span>
                      <span className="text-sm font-semibold text-ink">{item.title}</span>
                    </div>
                    <button
                      type="button"
                      aria-expanded={is_open}
                      onClick={() => toggle_item(idx)}
                      className="inline-flex min-h-[44px] items-center gap-1 rounded-lg px-2.5 text-xs font-semibold text-brand-700 hover:bg-brand-100"
                    >
                      {is_open ? t("evidence_hide_details") : t("evidence_show_details")}
                      {is_open ? (
                        <ChevronUp className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
                      ) : (
                        <ChevronDown className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
                      )}
                    </button>
                  </div>
                  {item.rule_hint === "apk.cert_sha256" && (
                    <div className="mt-2">
                      {item.detail.match(/\b[0-9a-f]{64}\b/gi)?.map((sha) => (
                        <code
                          key={sha}
                          data-testid="apk_cert_sha256"
                          className="block break-all rounded-md bg-surface px-2 py-1 font-mono text-xs text-ink"
                        >
                          {sha.toLowerCase()}
                        </code>
                      ))}
                    </div>
                  )}
                  {is_open && (
                    <div className="mt-2 border-t border-line pt-2 text-xs text-body">
                      <p>{item.detail}</p>
                      {item.rule_hint && (
                        <p className="mt-1 font-mono text-muted">{item.rule_hint}</p>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {checked.length > 0 && (
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wide text-muted">
            {t("checked_heading")}
          </h3>
          <div className="mt-2 flex flex-wrap gap-2">
            {checked.map((name) => (
              <span
                key={name}
                className="rounded-lg border border-line bg-canvas px-2.5 py-1 font-mono text-xs text-muted"
              >
                {name}
              </span>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
