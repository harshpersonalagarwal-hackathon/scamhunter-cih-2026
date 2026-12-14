import { AlertTriangle, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

export interface ErrorStateProps {
  status_code: number;
  detail?: string;
  on_retry?: () => void;
}

export function ErrorState({ status_code, detail, on_retry }: ErrorStateProps) {
  const { t } = useTranslation();

  let title = t("error_server_down_title");
  let body = detail || t("error_server_down_body");

  if (status_code === 413) {
    title = t("error_413_title");
    body = detail || t("over_limit_error");
  } else if (status_code === 415) {
    title = t("error_415_title");
  } else if (status_code === 429) {
    title = t("error_429_title");
    body = detail || t("error_429_body");
  } else if (status_code === 503) {
    title = t("error_503_title");
  } else if (status_code === 404) {
    title = t("error_not_found_title");
  } else if (status_code === 0) {
    body = t("error_server_down_body");
  }

  return (
    <div
      role="alert"
      className="rounded-2xl border border-verdict-suspicious-border bg-verdict-suspicious-bg p-6 text-ink"
    >
      <div className="flex items-start gap-3">
        <AlertTriangle
          className="mt-0.5 h-5 w-5 shrink-0 text-verdict-suspicious-fg"
          strokeWidth={1.75}
          aria-hidden="true"
        />
        <div className="flex-1">
          <h2 className="font-heading text-lg font-bold text-verdict-suspicious-fg">{title}</h2>
          <p className="mt-1 text-sm text-body">{body}</p>
          <div className="mt-4 flex flex-wrap gap-3">
            {on_retry && (
              <button
                type="button"
                onClick={on_retry}
                className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-action px-4 py-2 text-sm font-semibold text-action-fg transition-colors hover:bg-action-hover"
              >
                <RefreshCw className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
                {t("error_retry")}
              </button>
            )}
            <Link
              to="/"
              className="inline-flex min-h-[44px] items-center rounded-xl border border-line bg-surface px-4 py-2 text-sm font-medium text-ink transition-colors hover:border-brand-700"
            >
              {t("error_back_home")}
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
