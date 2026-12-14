import { ImagePlus, Paperclip, X } from "lucide-react";
import { type ClipboardEvent, type DragEvent, useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { extract_clipboard_file } from "../utils/clipboard_file";

export interface DropZoneProps {
  file: File | null;
  disabled?: boolean;
  server_error?: string | null;
  on_select: (file: File) => void;
  on_clear: () => void;
}

function format_file_size(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

export function DropZone({
  file,
  disabled = false,
  server_error,
  on_select,
  on_clear,
}: DropZoneProps) {
  const { t } = useTranslation();
  const input_id = useId();
  const input_ref = useRef<HTMLInputElement | null>(null);
  const [dragging, set_dragging] = useState(false);
  const [local_error, set_local_error] = useState<string | null>(null);
  const [preview_url, set_preview_url] = useState<string | null>(null);

  useEffect(() => {
    if (!file || !file.type.startsWith("image/")) {
      set_preview_url(null);
      return undefined;
    }
    if (typeof URL.createObjectURL !== "function") {
      set_preview_url(null);
      return undefined;
    }
    const url = URL.createObjectURL(file);
    set_preview_url(url);
    return () => {
      if (typeof URL.revokeObjectURL === "function") {
        URL.revokeObjectURL(url);
      }
    };
  }, [file]);

  const accept_file = (picked: File | null) => {
    if (!picked) {
      return;
    }
    if (picked.size === 0) {
      set_local_error(t("drop_zone_empty_file_error"));
      return;
    }
    set_local_error(null);
    on_select(picked);
  };

  const handle_drag_over = (evt: DragEvent<HTMLDivElement>) => {
    evt.preventDefault();
    if (!disabled) {
      set_dragging(true);
    }
  };

  const handle_drag_leave = (evt: DragEvent<HTMLDivElement>) => {
    evt.preventDefault();
    set_dragging(false);
  };

  const handle_drop = (evt: DragEvent<HTMLDivElement>) => {
    evt.preventDefault();
    set_dragging(false);
    if (disabled) {
      return;
    }
    const dropped = evt.dataTransfer?.files?.[0] ?? null;
    accept_file(dropped);
  };

  const handle_paste = (evt: ClipboardEvent<HTMLDivElement>) => {
    if (disabled) {
      return;
    }
    const pasted = extract_clipboard_file(evt);
    if (pasted) {
      evt.preventDefault();
      accept_file(pasted);
    }
  };

  const active_error = server_error || local_error;

  return (
    <div className="space-y-2">
      <div
        role="region"
        aria-label={t("drop_zone_title")}
        data-testid="drop_zone_region"
        onDragOver={handle_drag_over}
        onDragLeave={handle_drag_leave}
        onDrop={handle_drop}
        onPaste={handle_paste}
        className={`rounded-xl border border-dashed p-3.5 transition-colors focus:border-brand-700 focus:outline-none ${
          dragging ? "border-brand-700 bg-brand-100" : "border-line bg-canvas"
        }`}
      >
        <input
          ref={input_ref}
          id={input_id}
          data-testid="drop_zone_input"
          type="file"
          disabled={disabled}
          accept="image/png,image/jpeg,image/webp,image/heic,image/heif,.heic,.heif,.apk"
          onChange={(evt) => {
            const picked = evt.target.files?.[0] ?? null;
            accept_file(picked);
            evt.target.value = "";
          }}
          className="sr-only"
        />

        {file ? (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex min-w-0 items-center gap-3">
              {preview_url ? (
                <img
                  src={preview_url}
                  alt={file.name}
                  className="h-12 w-12 shrink-0 rounded-lg border border-line object-cover"
                />
              ) : (
                <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-lg border border-line bg-surface">
                  <Paperclip
                    className="h-5 w-5 text-brand-700"
                    strokeWidth={1.75}
                    aria-hidden="true"
                  />
                </div>
              )}
              <div className="min-w-0">
                <p className="truncate text-sm font-semibold text-ink">{file.name}</p>
                <p className="font-mono text-xs text-muted">{format_file_size(file.size)}</p>
              </div>
            </div>
            <button
              type="button"
              disabled={disabled}
              onClick={() => {
                set_local_error(null);
                on_clear();
              }}
              aria-label={t("drop_zone_remove")}
              className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center gap-1 rounded-lg border border-line bg-surface px-3 text-xs font-semibold text-ink hover:bg-brand-100 disabled:opacity-60"
            >
              <X className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
              <span>{t("drop_zone_remove")}</span>
            </button>
          </div>
        ) : (
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-2.5">
              <ImagePlus
                className="mt-0.5 h-5 w-5 shrink-0 text-brand-700"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <div>
                <p className="text-sm font-semibold text-ink">{t("drop_zone_title")}</p>
                <p className="text-xs text-muted">{t("drop_zone_hint")}</p>
              </div>
            </div>
            <label
              htmlFor={input_id}
              className="inline-flex min-h-[44px] shrink-0 cursor-pointer items-center justify-center rounded-xl border border-line bg-surface px-4 py-2 text-sm font-semibold text-ink transition-colors hover:border-brand-700 hover:bg-brand-100"
            >
              {t("drop_zone_choose")}
            </label>
          </div>
        )}
      </div>

      {active_error && (
        <p
          role="alert"
          data-testid="drop_zone_error"
          className="text-sm font-medium text-verdict-suspicious-fg"
        >
          {active_error}
        </p>
      )}
    </div>
  );
}
