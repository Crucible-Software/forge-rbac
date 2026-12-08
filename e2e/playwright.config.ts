import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: './tests',
  timeout: 60_000,
  retries: 0,
  use: {
    baseURL: process.env.IGNITION_URL || 'http://localhost:18089',
    viewport: { width: 1200, height: 800 },
    deviceScaleFactor: 2,
    screenshot: 'only-on-failure',
  },
})
