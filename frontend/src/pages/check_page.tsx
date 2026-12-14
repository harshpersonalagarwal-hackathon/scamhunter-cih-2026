import { ArrowLeft } from "lucide-react";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useParams } from "react-router-dom";

import type { PackCreateResponse, UiLanguage } from "../api/types";
import { CheckTimeline } from "../components/check_timeline";
import { ErrorState } from "../components/error_state";
import { EvidenceList } from "../components/evidence_list";
import { GoldenHourCallout } from "../components/golden_hour_callout";
import { NextSteps } from "../components/next_steps";
import { PackForm } from "../components/pack_form";
import { VerdictCard } from "../components/verdict_card";
import { WakeBanner } from "../components/wake_banner";
import { useCheckStream } from "../hooks/use_check_stream";
import { save_history_entry } from "../utils/history_db";

export function CheckPage() {
  const { check_id } = useParams<{ check_id: string }>();
  const { t, i18n } = useTranslation();
  const { result, events, error, is_waking, using_polling, retry } = useCheckStream(check_id);
  const [pack_open, set_pack_open] = useState(false);

  const ui_lang = (i18n.language || "en").slice(0, 2) as UiLanguage;

  useEffect(() => {
    if (!result || result.status !== "done" || !result.verdict) {
      return;
    }
    void save_history_entry({
      check_id: result.check_id,
      verdict: result.verdict,
      summary: result.summary ?? "",
      input_kind: result.input_kind,
      created_at: result.created_at,
    });
  }, [result]);

  if (error) {
    return (
      <div className="mx-auto max-w-[780px] space-y-6">
        <WakeBanner visible={is_waking} />
        <ErrorState status_code={error.status_code} detail={error.message} on_retry={retry} />
      </div>
    );
  }

  if (!result || result.status === "queued" || result.status === "running") {
    return (
      <div className="mx-auto max-w-[780px] space-y-6">
        <WakeBanner visible={is_waking} />
        <CheckTimeline events={events} using_polling={using_polling} />
      </div>
    );
  }

  if (result.status === "failed" || !result.verdict) {
    return (
      <div className="mx-auto max-w-[780px] space-y-6">
        <ErrorState status_code={500} on_retry={retry} />
      </div>
    );
  }

  const handle_pack_created = (pack: PackCreateResponse) => {
    if (!result.verdict) {
      return;
    }
    void save_history_entry({
      check_id: result.check_id,
      verdict: result.verdict,
      summary: result.summary ?? "",
      input_kind: result.input_kind,
      created_at: result.created_at,
      pack_case_id: pack.case_id,
      pack_download_url: pack.download_url,
    });
  };

  return (
    <div className="mx-auto max-w-[780px] space-y-6">
      <VerdictCard
        verdict={result.verdict}
        score={result.score ?? 0}
        summary={result.summary ?? ""}
        cached={result.cached}
      />

      <GoldenHourCallout
        verdict={result.verdict}
        pack_open={pack_open}
        on_toggle_pack={() => set_pack_open((prev) => !prev)}
      />

      {pack_open && (result.verdict === "SUSPICIOUS" || result.verdict === "INCONCLUSIVE") && (
        <PackForm
          check_id={result.check_id}
          default_language={ui_lang === "hi" || ui_lang === "mr" ? ui_lang : "en"}
          on_created={handle_pack_created}
        />
      )}

      <NextSteps steps={result.next_steps} />

      <EvidenceList
        reasons={result.reasons}
        checked={result.checked}
        evidence_items={result.evidence_items}
      />

      {result.masked_text && (
        <section className="rounded-2xl border border-line bg-surface p-5">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-muted">
            {t("masked_preview_heading")}
          </h2>
          <pre className="mt-2 overflow-x-auto whitespace-pre-wrap rounded-xl bg-canvas p-3.5 font-mono text-xs text-ink">
            {result.masked_text}
          </pre>
        </section>
      )}

      <div>
        <Link
          to="/"
          className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-line bg-surface px-4 py-2.5 text-sm font-semibold text-ink transition-colors hover:border-brand-700"
        >
          <ArrowLeft className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
          {t("check_another")}
        </Link>
      </div>
    </div>
  );
}
