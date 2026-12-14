import { Shield } from "lucide-react";

export function App() {
  return (
    <div className="min-h-screen bg-canvas text-body">
      <header className="border-b border-line bg-surface">
        <div className="mx-auto flex max-w-[1120px] items-center justify-between px-4 py-4">
          <div className="flex items-center gap-2 text-brand-900">
            <Shield className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
            <span className="font-heading text-xl font-bold tracking-tight">ScamHunter</span>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-[1120px] px-4 py-8">
        <h1 className="font-heading text-3xl font-bold text-ink">
          Check a suspicious message, link, QR code or APK
        </h1>
      </main>
      <footer className="border-t border-line bg-surface">
        <div className="mx-auto max-w-[1120px] px-4 py-4 text-sm text-muted">
          Call 1930 for cyber fraud
        </div>
      </footer>
    </div>
  );
}
