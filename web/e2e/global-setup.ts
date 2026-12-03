import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SERVE_TIMEOUT_MS = 60_000;

/** Runs a command to completion and throws with its output if it fails. */
function run(command: string, args: string[], options: { cwd: string; env?: NodeJS.ProcessEnv; input?: string }) {
  const result = spawnSync(command, args, { ...options, encoding: 'utf8' });
  if (result.error) throw new Error(`${command} ${args.join(' ')}: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(' ')} exited with ${result.status}\n${result.stdout}${result.stderr}`);
  }
}

/**
 * Prepares a throwaway PiM: a temporary data directory with the offline
 * mirror fixture and one stored secret, and "pim serve" listening on a free
 * loopback port. The tests read the URL with token from PIM_E2E_URL.
 */
export default async function globalSetup() {
  const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
  if (!process.env.PIM_E2E_BIN && !existsSync(join(root, 'web', 'dist', 'index.html'))) {
    throw new Error('web/dist is empty: run "npm run build" first, so the pim binary embeds the UI');
  }

  const dir = mkdtempSync(join(tmpdir(), 'pim-e2e-'));
  process.env.PIM_E2E_DIR = dir;
  try {
    const dataDir = join(dir, 'data');
    mkdirSync(dataDir);

    // Every pim process gets the temporary folder, so none can fall back to
    // the user's real data directory.
    const env: NodeJS.ProcessEnv = { ...process.env, PIM_DATA_DIR: dataDir, PIM_ADDR: '127.0.0.1:0' };
    delete env.PIM_MODELS;
    delete env.PIM_ALLOW_REMOTE;

    let bin = process.env.PIM_E2E_BIN;
    if (!bin) {
      bin = join(dir, process.platform === 'win32' ? 'pim.exe' : 'pim');
      run('go', ['build', '-o', bin, './cmd/pim'], { cwd: root });
    }

    run('go', ['run', './internal/e2e/load', '--db', join(dataDir, 'pim.db')], { cwd: root, env });

    // A stored key lets the settings test check that values never reach the page.
    const secret = `e2e-${randomBytes(16).toString('hex')}`;
    run(bin, ['secrets', 'set', 'NVD_API_KEY', '--dir', dataDir], { cwd: dir, env, input: secret });
    process.env.PIM_E2E_SECRET = secret;

    const log = join(dir, 'serve.log');
    const server = spawn(bin, ['serve'], { cwd: dir, env, stdio: ['ignore', 'pipe', openSync(log, 'w')] });
    process.env.PIM_E2E_PID = String(server.pid);

    const url = await new Promise<string>((done, fail) => {
      let output = '';
      const timer = setTimeout(() => fail(new Error(`pim serve printed no URL in ${SERVE_TIMEOUT_MS} ms`)), SERVE_TIMEOUT_MS);
      server.on('exit', (code) => {
        clearTimeout(timer);
        fail(new Error(`pim serve exited with ${code}\n${readFileSync(log, 'utf8')}`));
      });
      server.stdout.on('data', (chunk: Buffer) => {
        output += chunk.toString('utf8');
        const match = /http:\/\/\S+#token=[0-9a-f]+/.exec(output);
        if (match) {
          clearTimeout(timer);
          done(match[0]);
        }
      });
    });
    // From here on, exiting is expected: teardown stops the server.
    server.removeAllListeners('exit');
    // Keep draining stdout so the server never blocks on a full pipe.
    server.stdout.resume();

    process.env.PIM_E2E_URL = url;
    process.env.PIM_E2E_ROOT = root;
  } catch (err) {
    if (process.env.PIM_E2E_PID) {
      try {
        process.kill(Number(process.env.PIM_E2E_PID));
      } catch {
        // Already gone.
      }
    }
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    throw err;
  }
}
