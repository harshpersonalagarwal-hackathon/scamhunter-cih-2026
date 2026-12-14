import { CheckCircle } from "lucide-react";
import { useTranslation } from "react-i18next";

export interface NextStepsProps {
  steps: string[];
}

export function NextSteps({ steps }: NextStepsProps) {
  const { t } = useTranslation();
  if (steps.length === 0) {
    return null;
  }
  return (
    <section className="rounded-2xl border border-line bg-surface p-6">
      <h2 className="font-heading text-lg font-bold text-ink">{t("next_steps_heading")}</h2>
      <ul className="mt-3 space-y-2.5">
        {steps.map((step) => (
          <li key={step} className="flex items-start gap-2.5 text-sm text-body">
            <CheckCircle
              className="mt-0.5 h-4 w-4 shrink-0 text-brand-700"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <span>{step}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}
