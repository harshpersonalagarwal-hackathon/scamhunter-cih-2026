import { AlertCircle, CheckCircle2, Loader2 } from "lucide-react";
import { useTranslation } from "react-i18next";

import type { CheckEvent } from "../api/types";

export interface CheckTimelineProps {
  events: CheckEvent[];
  using_polling?: boolean;
}

const STEP_LABEL_KEY: Record<string, string> = {
  received: "step_received",
  ocr: "step_ocr",
  trust: "step_trust",
  apk: "step_apk",
  rules: "step_rules",
  explain: "step_explain",
  done: "step_done",
};

interface GroupedStep {
  step: string;
  status: string;
  summary: string;
  seq: number;
}

export function CheckTimeline({ events, using_polling }: CheckTimelineProps) {
  const { t } = useTranslation();

  const grouped: GroupedStep[] = [];
  const index_by_step = new Map<string, number>();

  for (const evt of events) {
    const existing_idx = index_by_step.get(evt.step);
    if (existing_idx === undefined) {
      index_by_step.set(evt.step, grouped.length);
      grouped.push({
        step: evt.step,
        status: evt.status,
        summary: evt.summary,
        seq: evt.seq,
      });
    } else {
      grouped[existing_idx] = {
        step: evt.step,
        status: evt.status,
        summary: evt.summary,
        seq: evt.seq,
      };
    }
  }

  return (
    <section className="rounded-2xl border border-line bg-surface p-6">
      <h1 className="font-heading text-2xl font-bold text-ink">{t("checking_heading")}</h1>
      <p className="mt-1 text-sm text-muted">{t("checking_subheading")}</p>

      {using_polling && <p className="mt-2 text-xs text-muted">{t("fallback_polling_note")}</p>}

      <ol className="mt-5 space-y-3">
        {grouped.map((item) => {
          const is_failed = item.status === "failed";
          const is_done = item.status === "completed";
          const label_key = STEP_LABEL_KEY[item.step];
          const title = label_key ? t(label_key) : item.step;

          return (
            <li
              key={`${item.step}-${item.seq}`}
              data-step={item.step}
              data-status={item.status}
              className="flex items-start gap-3 rounded-xl border border-line bg-canvas px-4 py-3"
            >
              {is_failed ? (
                <AlertCircle
                  className="mt-0.5 h-5 w-5 shrink-0 text-verdict-inconclusive-fg"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
              ) : is_done ? (
                <CheckCircle2
                  className="mt-0.5 h-5 w-5 shrink-0 text-brand-700"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
              ) : (
                <Loader2
                  className="mt-0.5 h-5 w-5 shrink-0 animate-spin text-brand-700"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
              )}
              <div className="min-w-0 flex-1">
                <p className="text-sm font-semibold text-ink">{title}</p>
                <p className="text-xs text-muted">
                  {is_failed ? `${t("step_failed")}: ${item.summary}` : item.summary}
                </p>
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
