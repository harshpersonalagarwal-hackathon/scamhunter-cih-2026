import { motion } from "framer-motion";
import { HelpCircle, Info, ShieldAlert } from "lucide-react";
import { useTranslation } from "react-i18next";

import type { Verdict } from "../api/types";

export interface VerdictCardProps {
  verdict: Verdict;
  score: number;
  summary: string;
  cached?: boolean;
}

export function VerdictCard({ verdict, score, summary, cached }: VerdictCardProps) {
  const { t } = useTranslation();

  const variant =
    verdict === "SUSPICIOUS"
      ? {
          container:
            "border-verdict-suspicious-border bg-verdict-suspicious-bg text-verdict-suspicious-fg",
          title: t("verdict_suspicious_title"),
          icon: <ShieldAlert className="h-7 w-7 shrink-0" strokeWidth={1.75} aria-hidden="true" />,
        }
      : verdict === "NO_STRONG_EVIDENCE"
        ? {
            container: "border-verdict-clear-border bg-verdict-clear-bg text-verdict-clear-fg",
            title: t("verdict_clear_title"),
            icon: <Info className="h-7 w-7 shrink-0" strokeWidth={1.75} aria-hidden="true" />,
          }
        : {
            container:
              "border-verdict-inconclusive-border bg-verdict-inconclusive-bg text-verdict-inconclusive-fg",
            title: t("verdict_inconclusive_title"),
            icon: <HelpCircle className="h-7 w-7 shrink-0" strokeWidth={1.75} aria-hidden="true" />,
          };

  const show_clear_caution =
    verdict === "NO_STRONG_EVIDENCE" &&
    !summary.toLowerCase().includes("does not mean it is safe") &&
    !summary.includes("सुरक्षित");

  return (
    <motion.section
      role="status"
      aria-live="polite"
      data-verdict={verdict}
      initial={{ opacity: 0.94, y: 4 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.14 }}
      className={`rounded-2xl border p-6 ${variant.container}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          {variant.icon}
          <div>
            <p className="font-mono text-xs font-medium uppercase tracking-wide">{verdict}</p>
            <h1 className="mt-1 font-heading text-2xl font-extrabold text-ink sm:text-3xl">
              {variant.title}
            </h1>
          </div>
        </div>

        <div className="flex flex-col items-end gap-1">
          <span className="border-current/25 rounded-full border bg-surface px-3 py-1 font-mono text-xs font-medium tabular-nums text-ink">
            {t("verdict_score_label", { score })}
          </span>
          {cached && (
            <span className="text-xs font-medium text-muted">{t("verdict_cached_badge")}</span>
          )}
        </div>
      </div>

      <p className="mt-4 text-base font-medium leading-relaxed text-ink">
        {show_clear_caution ? t("verdict_clear_caution") : summary}
      </p>
      {show_clear_caution && summary && summary !== t("verdict_clear_caution") && (
        <p className="mt-2 text-sm text-muted">{summary}</p>
      )}
    </motion.section>
  );
}
