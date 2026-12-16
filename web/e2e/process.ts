export function sleep(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

export function processAlive(pid: number): boolean {
	if (!Number.isInteger(pid) || pid <= 1) return false;
	try {
		process.kill(pid, 0);
		return true;
	} catch {
		return false;
	}
}

/**
 * SIGTERM, wait, then SIGKILL. Safe when the process already exited; throws a
 * descriptive error when the process is still alive after both signals.
 */
export async function stopProcess(pid: number, timeoutMs = 10_000): Promise<void> {
	if (!Number.isInteger(pid) || pid <= 1) {
		throw new Error(`refusing to stop invalid pid ${String(pid)}`);
	}
	if (!processAlive(pid)) return;
	try {
		process.kill(pid, 'SIGTERM');
	} catch (error) {
		if (!processAlive(pid)) return;
		throw new Error(
			`failed to send SIGTERM to pid ${pid}: ${error instanceof Error ? error.message : String(error)}`,
			{ cause: error }
		);
	}
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (!processAlive(pid)) return;
		await sleep(100);
	}
	try {
		process.kill(pid, 'SIGKILL');
	} catch (error) {
		if (!processAlive(pid)) return;
		throw new Error(
			`failed to send SIGKILL to pid ${pid}: ${error instanceof Error ? error.message : String(error)}`,
			{ cause: error }
		);
	}
	const killDeadline = Date.now() + 2000;
	while (Date.now() < killDeadline && processAlive(pid)) {
		await sleep(50);
	}
	if (processAlive(pid)) {
		throw new Error(`process ${pid} did not exit after SIGTERM (${timeoutMs}ms) and SIGKILL (2000ms)`);
	}
}
