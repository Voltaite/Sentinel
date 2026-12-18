import path from 'node:path';

import { defineConfig } from '@playwright/test';

const runDir = process.env.SENTINEL_E2E_RUN_DIR ?? '/tmp/sentinel-e2e-artifacts';

export default defineConfig({
	testDir: './e2e/specs',
	outputDir: path.join(runDir, 'test-results'),
	globalSetup: './e2e/global-setup.ts',
	globalTeardown: './e2e/global-teardown.ts',
	fullyParallel: false,
	workers: 1,
	retries: 0,
	timeout: 90_000,
	expect: {
		timeout: 12_000
	},
	reporter: [['list']],
	use: {
		browserName: 'chromium',
		headless: true,
		timezoneId: 'America/New_York',
		trace: 'retain-on-failure',
		screenshot: 'only-on-failure',
		video: 'off',
		actionTimeout: 12_000,
		navigationTimeout: 20_000
	}
});
