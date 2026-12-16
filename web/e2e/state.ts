import fs from 'node:fs';

import type { E2EState } from './types';

export function stateFilePath(): string {
	const path = process.env.SENTINEL_E2E_STATE_FILE;
	if (!path) {
		throw new Error(
			'SENTINEL_E2E_STATE_FILE is not set; run the suite with `pnpm test:e2e` from web/'
		);
	}
	return path;
}

export function readState(): E2EState {
	return JSON.parse(fs.readFileSync(stateFilePath(), 'utf8')) as E2EState;
}
