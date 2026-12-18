#!/usr/bin/env node
import { run } from './cli.ts';

let stop: AbortController | undefined;

const code = await run(process.argv.slice(2), {
  out: (s) => process.stdout.write(`${s}\n`),
  err: (s) => process.stderr.write(`${s}\n`),
  env: process.env,
  // Only the commands that run until interrupted read this, so only they take over Ctrl-C and
  // SIGTERM (to close the registry cleanly). Every other command is interrupted as usual.
  get signal() {
    if (!stop) {
      const controller = new AbortController();
      stop = controller;
      for (const sig of ['SIGINT', 'SIGTERM'] as const) process.once(sig, () => controller.abort());
    }
    return stop.signal;
  },
});
process.exitCode = code;
