import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { ApiError, api_url, fetch_check_result } from "../api/client";
import type { CheckEvent, CheckResultResponse, UiLanguage } from "../api/types";

export interface CheckStreamState {
  result: CheckResultResponse | null;
  events: CheckEvent[];
  error: ApiError | null;
  is_waking: boolean;
  using_polling: boolean;
  retry: () => void;
}

export function useCheckStream(check_id: string | undefined): CheckStreamState {
  const { i18n } = useTranslation();
  const ui_lang = ((i18n.language || "en").slice(0, 2) as UiLanguage) || "en";
  const [result, set_result] = useState<CheckResultResponse | null>(null);
  const [events, set_events] = useState<CheckEvent[]>([]);
  const [error, set_error] = useState<ApiError | null>(null);
  const [is_waking, set_is_waking] = useState(false);
  const [using_polling, set_using_polling] = useState(false);
  const [attempt, set_attempt] = useState(0);

  const retry = useCallback(() => {
    set_error(null);
    set_attempt((prev) => prev + 1);
  }, []);

  useEffect(() => {
    if (!check_id) {
      return;
    }
    let cancelled = false;
    let source: EventSource | null = null;
    let poll_timer: ReturnType<typeof setInterval> | null = null;

    const load_final = async () => {
      try {
        const data = await fetch_check_result(
          check_id,
          () => {
            if (!cancelled) {
              set_is_waking(true);
            }
          },
          ui_lang,
        );
        if (cancelled) {
          return;
        }
        set_is_waking(false);
        set_result(data);
        if (data.status === "done" || data.status === "failed") {
          source?.close();
          if (poll_timer !== null) {
            clearInterval(poll_timer);
            poll_timer = null;
          }
        }
      } catch (err) {
        if (cancelled) {
          return;
        }
        set_is_waking(false);
        set_error(err instanceof ApiError ? err : new ApiError(0, "network_unreachable"));
      }
    };

    const start_polling = () => {
      if (cancelled || poll_timer !== null) {
        return;
      }
      set_using_polling(true);
      void load_final();
      poll_timer = setInterval(() => {
        void load_final();
      }, 650);
    };

    void (async () => {
      try {
        const initial = await fetch_check_result(
          check_id,
          () => {
            if (!cancelled) {
              set_is_waking(true);
            }
          },
          ui_lang,
        );
        if (cancelled) {
          return;
        }
        set_is_waking(false);
        set_result(initial);
        if (initial.status === "done" || initial.status === "failed") {
          return;
        }

        if (typeof EventSource === "undefined") {
          start_polling();
          return;
        }

        source = new EventSource(api_url(`/api/checks/${encodeURIComponent(check_id)}/events`));
        source.onmessage = (msg: MessageEvent<string>) => {
          if (cancelled) {
            return;
          }
          try {
            const evt = JSON.parse(msg.data) as CheckEvent;
            set_events((prev) => {
              if (prev.some((item) => item.seq === evt.seq)) {
                return prev;
              }
              return [...prev, evt].sort((a, b) => a.seq - b.seq);
            });
            if (evt.step === "done" || evt.status === "failed") {
              void load_final();
            }
          } catch {
            // Ignore malformed SSE ping frame
          }
        };
        source.onerror = () => {
          source?.close();
          start_polling();
        };
      } catch (err) {
        if (cancelled) {
          return;
        }
        set_is_waking(false);
        set_error(err instanceof ApiError ? err : new ApiError(0, "network_unreachable"));
      }
    })();

    return () => {
      cancelled = true;
      source?.close();
      if (poll_timer !== null) {
        clearInterval(poll_timer);
      }
    };
  }, [check_id, attempt, ui_lang]);

  return { result, events, error, is_waking, using_polling, retry };
}
