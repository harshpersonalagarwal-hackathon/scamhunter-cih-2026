import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate, useSearchParams } from "react-router-dom";

import { ApiError, create_check } from "../api/client";
import type { UiLanguage } from "../api/types";
import { ErrorState } from "../components/error_state";
import { WakeBanner } from "../components/wake_banner";

const SHARE_CACHE = "scamhunter-share-v1";

export function ShareTargetPage() {
  const { t, i18n } = useTranslation();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [error, set_error] = useState<ApiError | null>(null);
  const [is_waking, set_is_waking] = useState(false);

  const ui_lang = (i18n.language || "en").slice(0, 2) as UiLanguage;
  const target_lang: UiLanguage = ui_lang === "hi" || ui_lang === "mr" ? ui_lang : "en";

  useEffect(() => {
    let active = true;
    const submit_shared = async () => {
      let text_parts = [params.get("title"), params.get("text"), params.get("url")]
        .filter((v): v is string => Boolean(v && v.trim()))
        .map((v) => v.trim());
      let shared_file: File | null = null;

      if (typeof caches !== "undefined") {
        try {
          const cache = await caches.open(SHARE_CACHE);
          const meta_resp = await cache.match("./__shared_meta");
          if (meta_resp) {
            const meta = (await meta_resp.json()) as {
              title?: string;
              text?: string;
              url?: string;
            };
            const cached_parts = [meta.title, meta.text, meta.url]
              .filter((v): v is string => Boolean(v && v.trim()))
              .map((v) => v.trim());
            if (cached_parts.length > 0) {
              text_parts = cached_parts;
            }
            await cache.delete("./__shared_meta");
          }
          const file_resp = await cache.match("./__shared_file");
          if (file_resp) {
            const blob = await file_resp.blob();
            const raw_name = decodeURIComponent(
              file_resp.headers.get("X-Filename") || "shared-file",
            );
            shared_file = new File([blob], raw_name, {
              type: blob.type || "application/octet-stream",
            });
            await cache.delete("./__shared_file");
          }
        } catch {
          // Proceed with URL params if Cache API is unavailable.
        }
      }

      const combined = text_parts.join("\n").trim();
      if (!combined && !shared_file) {
        if (active) {
          navigate("/", { replace: true });
        }
        return;
      }

      try {
        const created = await create_check(
          { text: combined || undefined, file: shared_file, lang: target_lang },
          () => {
            if (active) {
              set_is_waking(true);
            }
          },
        );
        if (active) {
          navigate(`/check/${created.check_id}`, { replace: true });
        }
      } catch (err) {
        if (active) {
          set_error(err instanceof ApiError ? err : new ApiError(0, "network_unreachable"));
        }
      }
    };

    void submit_shared();
    return () => {
      active = false;
    };
  }, [navigate, params, target_lang]);

  if (error) {
    return (
      <div className="mx-auto max-w-[780px] space-y-6">
        <ErrorState status_code={error.status_code} detail={error.message} />
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-[780px] space-y-6">
      <WakeBanner visible={is_waking} />
      <section role="status" className="rounded-2xl border border-line bg-surface p-6">
        <h1 className="font-heading text-xl font-bold text-ink">{t("checking_heading")}</h1>
        <p className="mt-1 text-sm text-muted">{t("share_target_processing")}</p>
      </section>
    </div>
  );
}
