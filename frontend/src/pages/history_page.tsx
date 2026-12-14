import { Download, History, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { api_url } from "../api/client";
import {
  type HistoryEntry,
  clear_history_entries,
  list_history_entries,
} from "../utils/history_db";

export function HistoryPage() {
  const { t } = useTranslation();
  const [entries, set_entries] = useState<HistoryEntry[]>([]);
  const [loaded, set_loaded] = useState(false);

  useEffect(() => {
    let active = true;
    void list_history_entries().then((rows) => {
      if (active) {
        set_entries(rows);
        set_loaded(true);
      }
    });
    return () => {
      active = false;
    };
  }, []);

  const handle_clear = async () => {
    await clear_history_entries();
    set_entries([]);
  };

  return (
    <div className="mx-auto max-w-[780px] space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-heading text-2xl font-extrabold text-ink">{t("history_title")}</h1>
          <p className="mt-1 text-sm text-body">{t("history_subtitle")}</p>
        </div>
        {entries.length > 0 && (
          <button
            type="button"
            data-testid="history_clear_btn"
            onClick={() => void handle_clear()}
            className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-line bg-surface px-4 py-2 text-sm font-semibold text-ink hover:border-verdict-suspicious-border"
          >
            <Trash2 className="h-4 w-4" aria-hidden="true" />
            {t("history_clear_all")}
          </button>
        )}
      </div>

      {loaded && entries.length === 0 ? (
        <section
          data-testid="history_empty_state"
          className="rounded-2xl border border-line bg-surface p-8 text-center"
        >
          <History className="mx-auto h-8 w-8 text-muted" aria-hidden="true" />
          <h2 className="mt-3 font-heading text-lg font-bold text-ink">
            {t("history_empty_title")}
          </h2>
          <p className="mt-1 text-sm text-muted">{t("history_empty_body")}</p>
          <Link
            to="/"
            className="mt-4 inline-flex min-h-[44px] items-center rounded-xl bg-action px-4 py-2 text-sm font-semibold text-action-fg transition-colors hover:bg-action-hover"
          >
            {t("nav_home")}
          </Link>
        </section>
      ) : (
        <ul className="space-y-3" data-testid="history_list">
          {entries.map((item) => (
            <li key={item.check_id} className="rounded-2xl border border-line bg-surface p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-brand-700">
                  {item.verdict}
                </span>
                <span className="font-mono text-xs text-muted">
                  {new Date(item.created_at).toLocaleString()}
                </span>
              </div>
              <p className="mt-1.5 text-sm font-medium text-ink">{item.summary}</p>
              <div className="mt-3 flex flex-wrap items-center gap-3">
                <Link
                  to={`/check/${item.check_id}`}
                  className="inline-flex min-h-[44px] items-center rounded-xl border border-line bg-canvas px-3 py-1.5 text-xs font-semibold text-ink hover:border-brand-700"
                >
                  {t("history_view_check")}
                </Link>
                {item.pack_download_url && item.pack_case_id && (
                  <a
                    href={api_url(item.pack_download_url)}
                    download={`${item.pack_case_id}.pdf`}
                    className="inline-flex min-h-[44px] items-center gap-1.5 rounded-xl bg-action px-3 py-1.5 text-xs font-semibold text-action-fg"
                  >
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    {item.pack_case_id}.pdf
                  </a>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
