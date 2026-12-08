import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from '@playwright/test';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const winPython = path.resolve(__dirname, '..', '.venv', 'Scripts', 'python.exe');
const unixPython = path.resolve(__dirname, '..', '.venv', 'bin', 'python');
const pythonCmd = process.env.PYTHON || (fs.existsSync(winPython) ? winPython : fs.existsSync(unixPython) ? unixPython : 'python3');

export default defineConfig({
  testDir: './e2e',
  workers: 1,
  timeout: 60_000,
  retries: 0,
  use: {
    baseURL: 'http://127.0.0.1:4173',
    headless: true,
    trace: 'retain-on-failure',
  },
  webServer: {
    command: `"${pythonCmd}" e2e/disposable_stack.py`,
    url: 'http://127.0.0.1:4173/',
    reuseExistingServer: false,
    timeout: 60_000,
  },
});
