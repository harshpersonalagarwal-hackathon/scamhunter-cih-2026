import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";

import { ApiError, create_check, fetch_health, start_demo_scenario } from "../api/client";
import type { UiLanguage } from "../api/types";
import { DemoChips } from "../components/demo_chips";
import { DropZone } from "../components/drop_zone";
import { ErrorState } from "../components/error_state";
import { PasteBox } from "../components/paste_box";
import { WakeBanner } from "../components/wake_banner";

export function HomePage() {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();

  const [selected_file, set_selected_file] = useState<File | null>(null);
  const [submitting, set_submitting] = useState(false);
  const [is_waking, set_is_waking] = useState(false);
  const [health_waking, set_health_waking] = useState(false);
  const [api_error, set_api_error] = useState<ApiError | null>(null);

  useEffect(() => {
    if (import.meta.env.MODE === "test") {
      return undefined;
    }
    let active = true;
    const timer = setTimeout(() => {
      if (active) {
        set_health_waking(true);
      }
    }, 1200);
    void fetch_health()
      .catch(() => undefined)
      .finally(() => {
        clearTimeout(timer);
        if (active) {
          set_health_waking(false);
        }
      });
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, []);

  const ui_lang = ((i18n.language || "en").slice(0, 2) as UiLanguage) || "en";
  const upload_server_error =
    api_error && (api_error.status_code === 413 || api_error.status_code === 415)
      ? api_error.message
      : null;

  const handle_submit = async (text: string) => {
    set_submitting(true);
    set_api_error(null);
    set_is_waking(false);
    try {
      const created = await create_check({ text, file: selected_file, lang: ui_lang }, () =>
        set_is_waking(true),
      );
      navigate(`/check/${created.check_id}`);
    } catch (err) {
      set_api_error(err instanceof ApiError ? err : new ApiError(0, "network_unreachable"));
    } finally {
      set_is_waking(false);
      set_submitting(false);
    }
  };

  const handle_demo_select = async (name: string) => {
    set_submitting(true);
    set_api_error(null);
    set_is_waking(false);
    try {
      const created = await start_demo_scenario(name, ui_lang, () => set_is_waking(true));
      navigate(`/check/${created.check_id}`);
    } catch (err) {
      set_api_error(err instanceof ApiError ? err : new ApiError(0, "network_unreachable"));
    } finally {
      set_is_waking(false);
      set_submitting(false);
    }
  };

  return (
    <div className="mx-auto max-w-[780px] space-y-6">
      <section className="space-y-2">
        <h1 className="font-heading text-3xl font-extrabold tracking-tight text-ink sm:text-4xl">
          {t("home_title")}
        </h1>
        <p className="text-base text-muted">{t("home_subtitle")}</p>
      </section>

      <WakeBanner visible={is_waking || health_waking} />

      {api_error && (
        <ErrorState
          status_code={api_error.status_code}
          detail={api_error.message}
          on_retry={() => set_api_error(null)}
        />
      )}

      <PasteBox
        submitting={submitting}
        allow_empty_text={selected_file !== null}
        server_error={api_error?.status_code === 422 ? api_error.message : null}
        on_image_paste={(file) => {
          set_api_error(null);
          set_selected_file(file);
        }}
        attachment_slot={
          <DropZone
            file={selected_file}
            disabled={submitting}
            server_error={upload_server_error}
            on_select={(file) => {
              set_api_error(null);
              set_selected_file(file);
            }}
            on_clear={() => {
              set_api_error(null);
              set_selected_file(null);
            }}
          />
        }
        on_submit={(text) => {
          void handle_submit(text);
        }}
      />

      <DemoChips
        disabled={submitting}
        on_select={(name) => {
          void handle_demo_select(name);
        }}
      />
    </div>
  );
}
