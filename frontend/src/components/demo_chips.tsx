import { Sparkles } from "lucide-react";
import { useTranslation } from "react-i18next";

export interface DemoItem {
  name: string;
  label_key:
    | "demo_digital_arrest"
    | "demo_fake_kyc_link"
    | "demo_echallan_apk"
    | "demo_investment_chat"
    | "demo_refund_upi_qr";
  desc_key:
    | "demo_digital_arrest_desc"
    | "demo_fake_kyc_desc"
    | "demo_echallan_desc"
    | "demo_investment_chat_desc"
    | "demo_refund_upi_qr_desc";
}

const DEMO_ITEMS: DemoItem[] = [
  {
    name: "investment_chat",
    label_key: "demo_investment_chat",
    desc_key: "demo_investment_chat_desc",
  },
  {
    name: "refund_upi_qr",
    label_key: "demo_refund_upi_qr",
    desc_key: "demo_refund_upi_qr_desc",
  },
  {
    name: "digital_arrest",
    label_key: "demo_digital_arrest",
    desc_key: "demo_digital_arrest_desc",
  },
  {
    name: "fake_kyc_link",
    label_key: "demo_fake_kyc_link",
    desc_key: "demo_fake_kyc_desc",
  },
  {
    name: "echallan_apk",
    label_key: "demo_echallan_apk",
    desc_key: "demo_echallan_desc",
  },
];

export interface DemoChipsProps {
  disabled: boolean;
  on_select: (name: string) => void;
}

export function DemoChips({ disabled, on_select }: DemoChipsProps) {
  const { t } = useTranslation();

  return (
    <section aria-label={t("try_sample_label")} className="space-y-2.5">
      <div className="flex items-center gap-2 text-sm font-semibold text-ink">
        <Sparkles className="h-4 w-4 text-brand-700" strokeWidth={1.75} aria-hidden="true" />
        <span>{t("try_sample_label")}</span>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {DEMO_ITEMS.map((item) => (
          <button
            key={item.name}
            type="button"
            disabled={disabled}
            onClick={() => on_select(item.name)}
            className="flex min-h-[44px] flex-col items-start justify-center rounded-2xl border border-line bg-surface px-4 py-3 text-left transition-colors hover:border-brand-700 hover:bg-brand-100 disabled:opacity-60"
          >
            <span className="text-sm font-semibold text-ink">{t(item.label_key)}</span>
            <span className="mt-0.5 text-xs text-muted">{t(item.desc_key)}</span>
          </button>
        ))}
      </div>
    </section>
  );
}
