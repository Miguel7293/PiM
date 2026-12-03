import { rmSync } from 'node:fs';

/** Stops the "pim serve" started by global-setup and deletes its data. */
export default async function globalTeardown() {
  const pid = Number(process.env.PIM_E2E_PID);
  if (pid) {
    try {
      process.kill(pid);
    } catch {
      // Already gone.
    }
    // Windows keeps the database locked until the process has really exited.
    for (let i = 0; i < 50; i++) {
      try {
        process.kill(pid, 0);
      } catch {
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  const dir = process.env.PIM_E2E_DIR;
  if (dir) rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
}
