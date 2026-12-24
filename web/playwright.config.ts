import { defineConfig } from "@playwright/test";
import { existsSync } from "node:fs";
import { resolve } from "node:path";

const windows = process.platform === "win32";
const environment = resolve(
  "../.venv",
  windows ? "Scripts/python.exe" : "bin/python",
);
const python =
  process.env.CLOUDDRIFT_PYTHON ??
  (existsSync(environment) ? environment : "python");

export default defineConfig({
  testDir: "./tests",
  workers: 1,
  timeout: 45_000,
  use: {
    baseURL: "http://127.0.0.1:8771",
    viewport: { width: 1440, height: 900 },
    launchOptions: {
      executablePath: process.env.CLOUDDRIFT_CHROME,
      args: ["--no-proxy-server"],
    },
    screenshot: "only-on-failure",
  },
  webServer: {
    command: `"${python}" tests/serve_fixture.py`,
    url: "http://127.0.0.1:8771/api/state",
    timeout: 45_000,
    stdout: "pipe",
    stderr: "pipe",
    reuseExistingServer: false,
  },
});
