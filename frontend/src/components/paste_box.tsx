import { Link2, Search } from "lucide-react";
import {
  type ClipboardEvent,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
  useMemo,
  useState,
} from "react";
import { useTranslation } from "react-i18next";

import { extract_clipboard_file } from "../utils/clipboard_file";

const MAX_TEXT_CHARS = 20000;
const LINK_DETECT_RE =
  /(?:https?:\/\/|hxxps?:\/\/|upi:\/\/|intent:\/\/)|(?:[a-z0-9-]+\s*\.\s*(?:bank\.in|gov\.in|com|in|org|net|xyz|top|click|test|example))/i;

export interface PasteBoxProps {
  submitting: boolean;
  allow_empty_text?: boolean;
  server_error?: string | null;
  attachment_slot?: ReactNode;
  on_image_paste?: (file: File) => void;
  on_submit: (text: string) => void;
}

export function PasteBox({
  submitting,
  allow_empty_text = false,
  server_error,
  attachment_slot,
  on_image_paste,
  on_submit,
}: PasteBoxProps) {
  const { t } = useTranslation();
  const [text, set_text] = useState("");
  const [local_error, set_local_error] = useState<string | null>(null);

  const has_link = useMemo(() => LINK_DETECT_RE.test(text), [text]);
  const over_limit = text.length > MAX_TEXT_CHARS;
  const active_error = local_error || server_error || (over_limit ? t("over_limit_error") : null);

  const trigger_submit = () => {
    const trimmed = text.trim();
    if (!trimmed && !allow_empty_text) {
      set_local_error(t("empty_input_error"));
      return;
    }
    if (text.length > MAX_TEXT_CHARS) {
      set_local_error(t("over_limit_error"));
      return;
    }
    set_local_error(null);
    on_submit(text);
  };

  const handle_form_submit = (evt: FormEvent) => {
    evt.preventDefault();
    trigger_submit();
  };

  const handle_key_down = (evt: KeyboardEvent<HTMLTextAreaElement>) => {
    if ((evt.metaKey || evt.ctrlKey) && evt.key === "Enter") {
      evt.preventDefault();
      trigger_submit();
    }
  };

  const handle_textarea_paste = (evt: ClipboardEvent<HTMLTextAreaElement>) => {
    if (!on_image_paste) {
      return;
    }
    const pasted = extract_clipboard_file(evt);
    if (pasted && pasted.size > 0) {
      evt.preventDefault();
      set_local_error(null);
      on_image_paste(pasted);
    }
  };

  return (
    <form
      onSubmit={handle_form_submit}
      className="rounded-2xl border border-line bg-surface p-4 sm:p-6"
    >
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <label htmlFor="scamhunter_paste_input" className="text-sm font-semibold text-ink">
          {t("paste_label")}
        </label>
        {has_link && (
          <span
            data-testid="link_detected_chip"
            className="inline-flex items-center gap-1.5 rounded-full bg-brand-100 px-3 py-1 text-xs font-semibold text-brand-900"
          >
            <Link2 className="h-3.5 w-3.5" strokeWidth={1.75} aria-hidden="true" />
            {t("link_detected")}
          </span>
        )}
      </div>

      <textarea
        id="scamhunter_paste_input"
        value={text}
        onChange={(evt) => {
          set_text(evt.target.value);
          if (local_error) {
            set_local_error(null);
          }
        }}
        onKeyDown={handle_key_down}
        onPaste={handle_textarea_paste}
        placeholder={t("paste_placeholder")}
        rows={5}
        className="min-h-[120px] w-full rounded-xl border border-line bg-canvas p-3.5 text-base text-ink placeholder:text-muted focus:border-brand-700 focus:outline-none"
      />

      {active_error && (
        <p role="alert" className="mt-2 text-sm font-medium text-verdict-suspicious-fg">
          {active_error}
        </p>
      )}

      {attachment_slot && <div className="mt-4">{attachment_slot}</div>}

      <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
        <span className="font-mono text-xs tabular-nums text-muted">
          {t("char_count", { count: text.length, max: MAX_TEXT_CHARS })}
        </span>
        <button
          type="submit"
          disabled={submitting}
          className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-xl bg-action px-6 py-2.5 text-base font-semibold text-action-fg transition-colors hover:bg-action-hover disabled:opacity-60"
        >
          <Search className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
          {submitting ? t("checking_submitting") : t("check_now")}
        </button>
      </div>
    </form>
  );
}
