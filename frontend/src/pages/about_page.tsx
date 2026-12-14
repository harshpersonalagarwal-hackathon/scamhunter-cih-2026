import { ArrowLeft, ExternalLink } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

export function AboutPage() {
  const { t } = useTranslation();

  const steps = [
    { title: t("about_step_1_title"), body: t("about_step_1_body") },
    { title: t("about_step_2_title"), body: t("about_step_2_body") },
    { title: t("about_step_3_title"), body: t("about_step_3_body") },
    { title: t("about_step_4_title"), body: t("about_step_4_body") },
  ];

  return (
    <div className="mx-auto max-w-[780px] space-y-6">
      <h1 className="font-heading text-3xl font-extrabold tracking-tight text-ink">
        {t("about_title")}
      </h1>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        {steps.map((item) => (
          <section key={item.title} className="rounded-2xl border border-line bg-surface p-5">
            <h2 className="font-heading text-base font-bold text-ink">{item.title}</h2>
            <p className="mt-2 text-sm leading-relaxed text-body">{item.body}</p>
          </section>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <Link
          to="/"
          className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-action px-5 py-2.5 text-sm font-semibold text-action-fg transition-colors hover:bg-action-hover"
        >
          <ArrowLeft className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
          {t("error_back_home")}
        </Link>
        <a
          href="../index.html"
          className="inline-flex min-h-[44px] items-center gap-2 rounded-xl border border-line bg-surface px-4 py-2.5 text-sm font-semibold text-ink transition-colors hover:border-brand-700"
        >
          {t("about_pitch_link")}
          <ExternalLink className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
        </a>
      </div>
    </div>
  );
}
