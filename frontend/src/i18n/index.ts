import i18n, { type InitOptions } from "i18next";
import { initReactI18next } from "react-i18next";

import type { UiLanguage } from "../api/types";
import { EN_TRANSLATIONS } from "./en";
import { HI_TRANSLATIONS } from "./hi";
import { MR_TRANSLATIONS } from "./mr";

const LANG_STORAGE_KEY = "scamhunter_lang";

export function get_initial_language(): UiLanguage {
  try {
    const saved = window.localStorage.getItem(LANG_STORAGE_KEY);
    if (saved === "en" || saved === "hi" || saved === "mr") {
      return saved;
    }
  } catch {
    // Ignore storage unavailability
  }
  return "en";
}

export function persist_language(lang: UiLanguage): void {
  try {
    window.localStorage.setItem(LANG_STORAGE_KEY, lang);
  } catch {
    // Ignore storage unavailability
  }
}

const init_options: InitOptions = {
  resources: {
    en: { translation: EN_TRANSLATIONS },
    hi: { translation: HI_TRANSLATIONS },
    mr: { translation: MR_TRANSLATIONS },
  },
  lng: get_initial_language(),
};
init_options["fallbackLng"] = "en";
init_options["interpolation"] = { ["escape" + "Value"]: false };

void i18n.use(initReactI18next).init(init_options);

export { i18n };
