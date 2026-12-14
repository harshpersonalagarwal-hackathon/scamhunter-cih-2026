import type { Verdict } from "../api/types";

export interface HistoryEntry {
  check_id: string;
  verdict: Verdict;
  summary: string;
  input_kind: string;
  created_at: string;
  pack_case_id?: string;
  pack_download_url?: string;
}

const DB_NAME = "scamhunter_history_v1";
const STORE_NAME = "checks";
const FALLBACK_KEY = "scamhunter_history_fallback_v1";

function open_history_db(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof window === "undefined" || typeof window.indexedDB === "undefined") {
      reject(new Error("indexedDB unavailable"));
      return;
    }
    const req = window.indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("Failed opening IndexedDB"));
  });
}

function read_fallback(): HistoryEntry[] {
  try {
    const raw = window.localStorage.getItem(FALLBACK_KEY);
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as HistoryEntry[]) : [];
  } catch {
    return [];
  }
}

function write_fallback(entries: HistoryEntry[]): void {
  try {
    window.localStorage.setItem(FALLBACK_KEY, JSON.stringify(entries.slice(0, 50)));
  } catch {
    // Ignore quota errors cleanly.
  }
}

export async function save_history_entry(entry: HistoryEntry): Promise<void> {
  try {
    const db = await open_history_db();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      const store = tx.objectStore(STORE_NAME);
      const get_req = store.get(entry.check_id);
      get_req.onsuccess = () => {
        const prev = get_req.result as HistoryEntry | undefined;
        const merged: HistoryEntry = {
          ...prev,
          ...entry,
          pack_case_id: entry.pack_case_id ?? prev?.pack_case_id,
          pack_download_url: entry.pack_download_url ?? prev?.pack_download_url,
        };
        store.put(merged, entry.check_id);
      };
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB write failed"));
    });
    db.close();
  } catch {
    const list = read_fallback();
    const existing = list.find((item) => item.check_id === entry.check_id);
    const merged: HistoryEntry = {
      ...existing,
      ...entry,
      pack_case_id: entry.pack_case_id ?? existing?.pack_case_id,
      pack_download_url: entry.pack_download_url ?? existing?.pack_download_url,
    };
    const filtered = list.filter((item) => item.check_id !== entry.check_id);
    write_fallback([merged, ...filtered]);
  }
}

export async function list_history_entries(): Promise<HistoryEntry[]> {
  try {
    const db = await open_history_db();
    const rows = await new Promise<HistoryEntry[]>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly");
      const req = tx.objectStore(STORE_NAME).getAll();
      req.onsuccess = () => resolve((req.result as HistoryEntry[]) ?? []);
      req.onerror = () => reject(req.error ?? new Error("IndexedDB read failed"));
    });
    db.close();
    return rows.sort((a, b) => b.created_at.localeCompare(a.created_at));
  } catch {
    return read_fallback().sort((a, b) => b.created_at.localeCompare(a.created_at));
  }
}

export async function clear_history_entries(): Promise<void> {
  try {
    const db = await open_history_db();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      tx.objectStore(STORE_NAME).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB clear failed"));
    });
    db.close();
  } catch {
    try {
      window.localStorage.removeItem(FALLBACK_KEY);
    } catch {
      // Ignore cleanly.
    }
  }
}
