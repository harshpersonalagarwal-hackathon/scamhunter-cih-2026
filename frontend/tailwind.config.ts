import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        brand: {
          900: "var(--brand-900)",
          700: "var(--brand-700)",
          100: "var(--brand-100)",
        },
        action: {
          DEFAULT: "var(--action)",
          hover: "var(--action-hover)",
          tint: "var(--action-tint)",
          fg: "var(--action-fg)",
        },
        canvas: "var(--canvas)",
        surface: "var(--surface)",
        ink: "var(--ink)",
        body: "var(--body)",
        muted: "var(--muted)",
        line: "var(--line)",
        verdict: {
          suspicious: {
            fg: "var(--verdict-suspicious-fg)",
            bg: "var(--verdict-suspicious-bg)",
            border: "var(--verdict-suspicious-border)",
          },
          clear: {
            fg: "var(--verdict-no-evidence-fg)",
            bg: "var(--verdict-no-evidence-bg)",
            border: "var(--verdict-no-evidence-border)",
          },
          inconclusive: {
            fg: "var(--verdict-inconclusive-fg)",
            bg: "var(--verdict-inconclusive-bg)",
            border: "var(--verdict-inconclusive-border)",
          },
        },
      },
      fontFamily: {
        heading: ["Plus Jakarta Sans", "Noto Sans Devanagari", "sans-serif"],
        sans: ["Inter", "Noto Sans Devanagari", "sans-serif"],
        mono: ["JetBrains Mono", "monospace"],
      },
    },
  },
  plugins: [],
};

export default config;
