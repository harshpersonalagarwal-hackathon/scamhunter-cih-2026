import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

export interface HashBadgeProps {
  label: string;
  hash: string;
  test_id?: string;
}

export function HashBadge({ label, hash, test_id }: HashBadgeProps) {
  const { t } = useTranslation();
  const [copied, set_copied] = useState(false);

  const handle_copy = async () => {
    try {
      await navigator.clipboard?.writeText(hash);
      set_copied(true);
      setTimeout(() => set_copied(false), 1800);
    } catch {
      set_copied(false);
    }
  };

  return (
    <div className="rounded-xl border border-line bg-canvas p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-semibold text-muted">{label}</span>
        <button
          type="button"
          onClick={() => void handle_copy()}
          aria-label={`${t("pack_copy_hash")} ${label}`}
          className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-line bg-surface px-2.5 py-1 text-xs font-semibold text-ink hover:border-brand-700"
        >
          {copied ? (
            <>
              <Check className="h-3.5 w-3.5 text-brand-700" aria-hidden="true" />
              <span>{t("pack_hash_copied")}</span>
            </>
          ) : (
            <>
              <Copy className="h-3.5 w-3.5 text-brand-700" aria-hidden="true" />
              <span>{t("pack_copy_hash")}</span>
            </>
          )}
        </button>
      </div>
      <code data-testid={test_id} className="mt-1.5 block break-all font-mono text-xs text-ink">
        {hash}
      </code>
    </div>
  );
}
