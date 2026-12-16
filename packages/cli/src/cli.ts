import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { createReadStream } from 'node:fs';
import { parseArgs } from 'node:util';
import { attesterFromPrivateKey } from '@accuard-tn/format';
import type { Address, Hex } from '@accuard-tn/format';
import { LocalFilter, buildSnapshot, snapshotDigest } from '@accuard-tn/filter';
import type { AddressMode, CheckResult } from '@accuard-tn/filter';
import { BUILTIN_DECODERS, BaitAgent, decodeLayers, replayJsonl } from '@accuard-tn/honeypot';
import { ForkProofVerifier } from '@accuard-tn/proof';
import { Registry } from '@accuard-tn/registry';

export const PUBLISHER_KEY_ENV = 'ACCUARD_TN_PUBLISHER_KEY';
export const ATTESTER_KEY_ENV = 'ACCUARD_TN_ATTESTER_KEY';

export const USAGE = `accuard-tn: Accuard threat network tools

  snapshot build   --registry <db> --out <file> [--ttl-days 7] [--address-mode both|bloom|exact]
                   [--fp-rate 0.001] [--fuzzy-threshold 6]          key: $${PUBLISHER_KEY_ENV}
  snapshot verify  --file <snapshot> --publisher <address> [--state <file>]

  check address <address> --chain <id> --file <snapshot> --publisher <address> [--state <file>]
  check text <text> | --text-file <path>  --file <snapshot> --publisher <address>
                   [--state <file>] [--no-decode]
  check tool --tool-file <json {name, description, inputSchema}> --file <snapshot> --publisher <address>

  honeypot replay  --in <capture.jsonl> --chain <id> [--out <records.jsonl>] [--registry <db>]
                   [--trusted-sensor <address>]... [--excerpts]     key: $${ATTESTER_KEY_ENV}

  registry submit  --registry <db> --in <records.jsonl> [--fork-url <rpc>] [--trusted-sensor <address>]...
  registry sweep   --registry <db>
  registry verify-log --registry <db>

Keys are read from the environment only, never from arguments (they would land in shell history
and the process list). Exit codes: 0 ok / not flagged, 1 flagged or verification failed, 2 usage
or other error.`;

export interface Io {
  out: (s: string) => void;
  err: (s: string) => void;
  env: Record<string, string | undefined>;
}

class UsageError extends Error {}

const OPTIONS = {
  registry: { type: 'string' },
  out: { type: 'string' },
  in: { type: 'string' },
  file: { type: 'string' },
  publisher: { type: 'string' },
  state: { type: 'string' },
  chain: { type: 'string' },
  'ttl-days': { type: 'string' },
  'address-mode': { type: 'string' },
  'fp-rate': { type: 'string' },
  'fuzzy-threshold': { type: 'string' },
  'text-file': { type: 'string' },
  'tool-file': { type: 'string' },
  'no-decode': { type: 'boolean' },
  excerpts: { type: 'boolean' },
  'fork-url': { type: 'string' },
  'trusted-sensor': { type: 'string', multiple: true },
  help: { type: 'boolean', short: 'h' },
} as const;

type Values = ReturnType<
  typeof parseArgs<{ options: typeof OPTIONS; allowPositionals: true }>
>['values'];

function need(v: Values, name: keyof Values): string {
  const x = v[name];
  if (typeof x !== 'string' || x === '') throw new UsageError(`--${name} is required`);
  return x;
}

function address(s: string, what: string): Address {
  if (!/^0x[0-9a-fA-F]{40}$/.test(s)) throw new UsageError(`${what} is not an address`);
  return s.toLowerCase() as Address;
}

function int(s: string, what: string): number {
  if (!/^\d+$/.test(s)) throw new UsageError(`${what} must be a whole number`);
  return Number(s);
}

function key(io: Io, name: string): Hex {
  const k = io.env[name];
  if (!k) throw new UsageError(`set ${name} in the environment`);
  if (!/^0x[0-9a-fA-F]{64}$/.test(k)) throw new UsageError(`${name} is not a 32-byte hex key`);
  return k as Hex;
}

const json = (x: unknown) => JSON.stringify(x, null, 2);

async function openFilter(v: Values): Promise<LocalFilter> {
  return LocalFilter.load(need(v, 'file'), address(need(v, 'publisher'), '--publisher'), {
    ...(v.state ? { statePath: v.state } : {}),
  });
}

function report(
  io: Io,
  result: CheckResult & { encodings?: string[]; layersChecked?: number },
): number {
  io.out(json(result));
  return result.flagged ? 1 : 0;
}

export async function run(argv: string[], io: Io): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  } catch (e) {
    io.err(`${(e as Error).message}\n\n${USAGE}`);
    return 2;
  }
  const { values: v, positionals: p } = parsed;
  if (v.help || p.length === 0) {
    io.out(USAGE);
    return p.length === 0 && !v.help ? 2 : 0;
  }
  const command = `${p[0]} ${p[1] ?? ''}`.trim();
  try {
    switch (command) {
      case 'snapshot build': {
        const publisher = attesterFromPrivateKey(key(io, PUBLISHER_KEY_ENV));
        const reg = new Registry({ path: need(v, 'registry') });
        try {
          const mode = (v['address-mode'] ?? 'both') as AddressMode;
          if (!['both', 'bloom', 'exact'].includes(mode))
            throw new UsageError('bad --address-mode');
          const sequence = reg.nextSnapshotSequence();
          const snap = await buildSnapshot(reg.active(), {
            publisher,
            sequence,
            ttlSeconds: int(v['ttl-days'] ?? '7', '--ttl-days') * 86_400,
            addressMode: mode,
            ...(v['fp-rate'] ? { falsePositiveRate: Number(v['fp-rate']) } : {}),
            ...(v['fuzzy-threshold']
              ? { fuzzyThreshold: int(v['fuzzy-threshold'], '--fuzzy-threshold') }
              : {}),
          });
          writeFileSync(need(v, 'out'), `${JSON.stringify(snap)}\n`);
          reg.recordSnapshot(sequence, snapshotDigest(snap));
          io.out(
            json({
              wrote: v.out,
              sequence,
              publisher: publisher.address,
              expiresAt: snap.expiresAt,
              addresses: snap.addresses.exact?.length ?? snap.addresses.bloom?.count ?? 0,
              delegates: snap.delegates.length,
              fakeTickers: snap.fakeTickers.length,
              payloads: snap.payloads.length,
              tools: snap.tools.length,
            }),
          );
          return 0;
        } finally {
          reg.close();
        }
      }
      case 'snapshot verify': {
        try {
          const f = await openFilter(v);
          io.out(json({ ok: true, ...f.info }));
          return 0;
        } catch (e) {
          io.out(json({ ok: false, why: (e as Error).message }));
          return 1;
        }
      }
      case 'check address': {
        const a = address(p[2] ?? '', 'the address to check');
        const f = await openFilter(v);
        return report(io, f.checkAddress(a, int(need(v, 'chain'), '--chain')));
      }
      case 'check text': {
        const text =
          v['text-file'] !== undefined
            ? readFileSync(v['text-file'], 'utf8')
            : p.slice(2).join(' ');
        if (!text) throw new UsageError('give the text, or --text-file');
        const f = await openFilter(v);
        // Fingerprints are of decoded text: check every decoded view of the input.
        const layers = v['no-decode']
          ? [{ text, encodings: [] as string[] }]
          : decodeLayers(text, BUILTIN_DECODERS);
        for (const layer of layers) {
          const r = f.checkPayload(layer.text);
          if (r.flagged) return report(io, { ...r, encodings: layer.encodings });
        }
        return report(io, { flagged: false, hits: [], layersChecked: layers.length });
      }
      case 'check tool': {
        const tool = JSON.parse(readFileSync(need(v, 'tool-file'), 'utf8')) as {
          name?: unknown;
          description?: unknown;
          inputSchema?: unknown;
        };
        if (typeof tool.name !== 'string' || typeof tool.description !== 'string') {
          throw new UsageError('tool file needs string name and description');
        }
        const f = await openFilter(v);
        return report(
          io,
          f.checkTool({
            name: tool.name,
            description: tool.description,
            inputSchema: tool.inputSchema,
          }),
        );
      }
      case 'honeypot replay': {
        const attester = attesterFromPrivateKey(key(io, ATTESTER_KEY_ENV));
        const agent = new BaitAgent({
          attester,
          chainId: int(need(v, 'chain'), '--chain'),
          includeExcerpt: v.excerpts === true,
        });
        const result = await replayJsonl(need(v, 'in'), agent);
        if (v.out) {
          writeFileSync(v.out, '');
          for (const r of result.records) appendFileSync(v.out, `${JSON.stringify(r)}\n`);
        }
        const submitted: unknown[] = [];
        if (v.registry) {
          const reg = new Registry({
            path: v.registry,
            trustedSensors: (v['trusted-sensor'] ?? []).map((a) => address(a, '--trusted-sensor')),
          });
          try {
            for (const r of result.records) {
              const s = await reg.submit(r);
              submitted.push(
                s.ok ? { id: s.value.id, status: s.value.status } : { id: r.id, error: s.why },
              );
            }
          } finally {
            reg.close();
          }
        }
        io.out(
          json({
            lines: result.lines,
            captures: result.captures,
            newRecords: result.records.length,
            reporter: attester.address,
            errors: result.errors,
            ...(v.registry ? { submitted } : {}),
          }),
        );
        return 0;
      }
      case 'registry submit': {
        const reg = new Registry({
          path: need(v, 'registry'),
          ...(v['fork-url'] ? { verifier: new ForkProofVerifier({ forkUrl: v['fork-url'] }) } : {}),
          trustedSensors: (v['trusted-sensor'] ?? []).map((a) => address(a, '--trusted-sensor')),
        });
        const results: unknown[] = [];
        let failed = 0;
        try {
          const rl = createInterface({
            input: createReadStream(need(v, 'in'), 'utf8'),
            crlfDelay: Infinity,
          });
          let line = 0;
          for await (const raw of rl) {
            line++;
            if (raw.trim() === '') continue;
            let record: unknown;
            try {
              record = JSON.parse(raw);
            } catch {
              results.push({ line, error: 'not JSON' });
              failed++;
              continue;
            }
            const s = await reg.submit(record);
            if (!s.ok) failed++;
            results.push(
              s.ok
                ? { line, id: s.value.id, status: s.value.status, reason: s.value.reason }
                : { line, error: s.why },
            );
          }
        } finally {
          reg.close();
        }
        io.out(json(results));
        return failed > 0 ? 1 : 0;
      }
      case 'registry sweep': {
        const reg = new Registry({ path: need(v, 'registry') });
        try {
          io.out(json({ expired: reg.sweepExpired() }));
          return 0;
        } finally {
          reg.close();
        }
      }
      case 'registry verify-log': {
        const reg = new Registry({ path: need(v, 'registry') });
        try {
          const r = reg.verifyLog();
          io.out(json(r));
          return r.ok ? 0 : 1;
        } finally {
          reg.close();
        }
      }
      default:
        throw new UsageError(`unknown command "${command}"`);
    }
  } catch (e) {
    if (e instanceof UsageError) {
      io.err(`${e.message}\n\n${USAGE}`);
      return 2;
    }
    // Messages only, never stacks or arguments: nothing secret is in them, and nothing leaks.
    io.err(`error: ${(e as Error).message}`);
    return 2;
  }
}
