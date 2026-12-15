// Adapted from drawlet/packages/simulator/src/anvil.ts (same owner).
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createServer } from 'node:net';
import { homedir } from 'node:os';
import { join } from 'node:path';

export interface AnvilOptions {
  /** Chain to copy. Leave out for an empty local chain (tests). */
  forkUrl?: string;
  forkBlockNumber?: bigint;
  /** Chain ID for an empty local chain. Ignored when forking (the fork's ID is used). */
  chainId?: number;
  /** Path to the anvil binary. Default: $ANVIL_PATH, then ~/.foundry/bin/anvil, then PATH. */
  binary?: string;
  /** How long to wait for anvil to start. Default 20 s (a fork fetches its first block). */
  startTimeoutMs?: number;
}

export interface AnvilInstance {
  url: string;
  stop(): Promise<void>;
}

/** True if an anvil binary can be found without searching PATH. */
export function anvilInstalled(explicit?: string): boolean {
  return [explicit, process.env['ANVIL_PATH'], join(homedir(), '.foundry/bin/anvil')].some(
    (c) => c !== undefined && c !== '' && existsSync(c),
  );
}

/** Where to find anvil: an existing file, or the bare name for the OS to look up in PATH. */
export function findAnvil(explicit?: string): string {
  const candidates = [explicit, process.env['ANVIL_PATH'], join(homedir(), '.foundry/bin/anvil')];
  for (const c of candidates) if (c && existsSync(c)) return c;
  return 'anvil';
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      server.close(() => {
        if (address && typeof address === 'object') resolve(address.port);
        else reject(new Error('could not pick a port'));
      });
    });
  });
}

/**
 * Start a private anvil node on 127.0.0.1 only. Anvil lets any caller impersonate any account and
 * rewrite any balance, so it must never be reachable from the network.
 */
export async function startAnvil(options: AnvilOptions = {}): Promise<AnvilInstance> {
  const binary = findAnvil(options.binary);
  const port = await freePort();
  const args = ['--host', '127.0.0.1', '--port', String(port), '--silent'];
  if (options.forkUrl) {
    args.push('--fork-url', options.forkUrl);
    if (options.forkBlockNumber !== undefined) {
      args.push('--fork-block-number', options.forkBlockNumber.toString());
    }
  } else if (options.chainId !== undefined) {
    args.push('--chain-id', String(options.chainId));
  }

  const child: ChildProcess = spawn(binary, args, { stdio: ['ignore', 'ignore', 'pipe'] });
  let failedToSpawn: Error | null = null;
  child.once('error', (e) => {
    failedToSpawn = e;
  });
  let stderr = '';
  child.stderr?.on('data', (chunk: Buffer) => {
    stderr = (stderr + chunk.toString()).slice(-4000);
  });
  const url = `http://127.0.0.1:${port}`;
  const killOnExit = () => child.kill('SIGTERM');
  process.once('exit', killOnExit);
  const stop = async () => {
    process.removeListener('exit', killOnExit);
    if (child.exitCode !== null || child.signalCode !== null) return;
    await new Promise<void>((resolve) => {
      child.once('exit', () => resolve());
      child.kill('SIGTERM');
    });
  };

  const deadline = Date.now() + (options.startTimeoutMs ?? 20_000);
  while (Date.now() < deadline) {
    if (failedToSpawn !== null) {
      throw new Error(`could not start anvil (${binary}). Install Foundry: https://getfoundry.sh`);
    }
    if (child.exitCode !== null) {
      throw new Error(`anvil exited with code ${child.exitCode}: ${stderr.trim()}`);
    }
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      });
      if (res.ok) return { url, stop };
    } catch {
      // not listening yet
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  await stop();
  throw new Error(`anvil did not start within the time limit. ${stderr.trim()}`);
}
