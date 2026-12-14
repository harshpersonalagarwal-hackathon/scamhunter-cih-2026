import { Clock } from "lucide-react";
import { useTranslation } from "react-i18next";

export interface WakeBannerProps {
  visible: boolean;
}

export function WakeBanner({ visible }: WakeBannerProps) {
  const { t } = useTranslation();
  if (!visible) {
    return null;
  }
  return (
    <div
      role="status"
      className="flex items-start gap-3 rounded-2xl border border-verdict-inconclusive-border bg-verdict-inconclusive-bg px-4 py-3 text-sm text-verdict-inconclusive-fg"
    >
      <Clock className="mt-0.5 h-5 w-5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
      <div>
        <p className="font-semibold">{t("waking_title")}</p>
        <p className="mt-0.5 text-body">{t("waking_body")}</p>
      </div>
    </div>
  );
}
