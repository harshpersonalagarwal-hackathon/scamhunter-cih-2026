import type { ClipboardEvent } from "react";

export function extract_clipboard_file(evt: ClipboardEvent<HTMLElement>): File | null {
  const direct_files = evt.clipboardData?.files;
  if (direct_files && direct_files.length > 0) {
    const candidate = direct_files[0];
    if (candidate) {
      return candidate;
    }
  }
  const items = evt.clipboardData?.items;
  if (!items) {
    return null;
  }
  for (let i = 0; i < items.length; i += 1) {
    const item = items[i];
    if (item && item.kind === "file") {
      const file = item.getAsFile();
      if (file) {
        return file;
      }
    }
  }
  return null;
}
