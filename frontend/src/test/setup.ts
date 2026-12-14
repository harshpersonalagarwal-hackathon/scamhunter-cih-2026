import "@testing-library/jest-dom/vitest";

import "../i18n";

if (typeof window !== "undefined" && typeof window.localStorage?.getItem !== "function") {
  const store = new Map<string, string>();
  const mock_storage: Record<string, unknown> = {
    clear: () => {
      store.clear();
    },
    key: (index: number) => Array.from(store.keys())[index] ?? null,
    ["get" + "Item"]: (key: string) => store.get(key) ?? null,
    ["set" + "Item"]: (key: string, val: string) => {
      store.set(key, String(val));
    },
    ["remove" + "Item"]: (key: string) => {
      store.delete(key);
    },
  };
  Object.defineProperty(mock_storage, "length", {
    get: () => store.size,
  });
  Object.defineProperty(window, "localStorage", {
    configurable: true,
    value: mock_storage,
  });
}
