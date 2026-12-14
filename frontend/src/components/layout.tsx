import { Moon, Shield, Sun } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import type { UiLanguage } from "../api/types";
import { persist_language } from "../i18n";
import { type ThemeMode, apply_theme, get_initial_theme } from "../utils/theme";

const LANGUAGES: Array<{ code: UiLanguage; label: string }> = [
  { code: "en", label: "EN" },
  { code: "hi", label: "हिंदी" },
  { code: "mr", label: "मराठी" },
];

export interface LayoutProps {
  children: ReactNode;
}

export function Layout({ children }: LayoutProps) {
  const { t, i18n } = useTranslation();
  const [theme, set_theme] = useState<ThemeMode>(() => get_initial_theme());

  useEffect(() => {
    apply_theme(theme, false);
  }, [theme]);

  const current_lang = (i18n.language || "en").slice(0, 2) as UiLanguage;

  const handle_lang = (code: UiLanguage) => {
    persist_language(code);
    void i18n.changeLanguage(code);
  };

  const handle_theme_toggle = () => {
    const next: ThemeMode = theme === "dark" ? "light" : "dark";
    apply_theme(next, true);
    set_theme(next);
  };

  return (
    <div className="flex min-h-screen flex-col bg-canvas text-body">
      <header className="border-b border-line bg-surface">
        <div className="mx-auto flex max-w-[1120px] flex-wrap items-center justify-between gap-3 px-4 py-3">
          <nav aria-label="Main" className="flex flex-wrap items-center gap-2 sm:gap-3">
            <Link
              to="/"
              className="flex min-h-[44px] items-center gap-2 font-heading text-xl font-extrabold tracking-tight text-brand-900"
            >
              <Shield
                className="h-5 w-5 shrink-0 text-brand-700"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <span>{t("app_name")}</span>
            </Link>
            <Link
              to="/verify"
              className="inline-flex min-h-[44px] items-center rounded-lg px-2 text-sm font-medium text-muted hover:text-ink"
            >
              {t("nav_verify")}
            </Link>
            <Link
              to="/history"
              className="inline-flex min-h-[44px] items-center rounded-lg px-2 text-sm font-medium text-muted hover:text-ink"
            >
              {t("nav_history")}
            </Link>
            <Link
              to="/about"
              className="inline-flex min-h-[44px] items-center rounded-lg px-2 text-sm font-medium text-muted hover:text-ink"
            >
              {t("nav_about")}
            </Link>
          </nav>

          <div className="flex items-center gap-2">
            <div
              role="group"
              aria-label={t("lang_label")}
              className="flex items-center rounded-xl border border-line bg-canvas p-1"
            >
              {LANGUAGES.map((item) => {
                const active = current_lang === item.code;
                return (
                  <button
                    key={item.code}
                    type="button"
                    onClick={() => handle_lang(item.code)}
                    aria-pressed={active}
                    className={`min-h-[36px] min-w-[44px] rounded-lg px-2.5 text-sm font-semibold ${
                      active ? "bg-brand-100 text-brand-900" : "text-muted hover:text-ink"
                    }`}
                  >
                    {item.label}
                  </button>
                );
              })}
            </div>

            <button
              type="button"
              onClick={handle_theme_toggle}
              aria-label={theme === "dark" ? t("theme_toggle_light") : t("theme_toggle_dark")}
              className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl border border-line bg-canvas text-ink hover:border-brand-700"
            >
              {theme === "dark" ? (
                <Sun className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
              ) : (
                <Moon className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
              )}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-[1120px] flex-1 px-4 py-8">{children}</main>

      <footer className="border-t border-line bg-surface">
        <div className="mx-auto flex max-w-[1120px] flex-col gap-1 px-4 py-4 text-sm text-muted sm:flex-row sm:items-center sm:justify-between">
          <a href="tel:1930" className="font-semibold text-ink hover:underline">
            {t("footer_helpline")}
          </a>
          <span>{t("footer_privacy")}</span>
        </div>
      </footer>
    </div>
  );
}
