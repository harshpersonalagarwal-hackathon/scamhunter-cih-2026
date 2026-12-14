import { existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import { defineConfig, devices } from "@playwright/test";

const CACHED_CHROMIUM_SHELL = path.join(
  os.homedir(),
  "Library/Caches/ms-playwright/chromium_headless_shell-1259/chrome-headless-shell-mac-arm64/chrome-headless-shell",
);

const USE_LOCAL_CACHED_SHELL = !process.env.CI && existsSync(CACHED_CHROMIUM_SHELL);

const LAUNCH_ARGS = ["--proxy-bypass-list=127.0.0.1;localhost"];

const PROJECTS = [
  {
    name: "chromium",
    use: {
      ...devices["Desktop Chrome"],
      launchOptions: {
        args: LAUNCH_ARGS,
        ...(USE_LOCAL_CACHED_SHELL ? { executablePath: CACHED_CHROMIUM_SHELL } : {}),
      },
    },
  },
];

if (process.env.CI) {
  PROJECTS.push({
    name: "webkit",
    use: { ...devices["Desktop Safari"] },
  });
}

const LOOPBACK_ENV = {
  ...process.env,
  NO_PROXY: "127.0.0.1,localhost",
  no_proxy: "127.0.0.1,localhost",
};

export default defineConfig({
  testDir: ".",
  testMatch: ["tests/**/*.spec.ts", ...(process.env.RECORD_DEMO_VIDEO === "1" ? ["demo_video.spec.ts"] : [])],
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  timeout: 45_000,
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:5174",
    trace: "on-first-retry",
  },
  projects: PROJECTS,
  webServer: [
    {
      command:
        "cd ../backend && mkdir -p var/uploads var/packs && DATABASE_URL=sqlite+aiosqlite:///./var/e2e.db QUEUE=inline DEMO_MODE=1 TEST_MODE=1 OFFLINE_MODE=1 FRONTEND_ORIGIN=http://127.0.0.1:5174 uv run --no-sync uvicorn scamhunter.main:app --host 127.0.0.1 --port 8100",
      url: "http://127.0.0.1:8100/api/health",
      env: LOOPBACK_ENV,
      reuseExistingServer: false,
      timeout: 30_000,
    },
    {
      command:
        "cd ../frontend && VITE_API_BASE='' VITE_PROXY_TARGET=http://127.0.0.1:8100 pnpm exec vite --host 127.0.0.1 --port 5174 --strictPort",
      url: "http://127.0.0.1:5174",
      env: LOOPBACK_ENV,
      reuseExistingServer: false,
      timeout: 30_000,
    },
  ],
});
