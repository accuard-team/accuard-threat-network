# Accuard Threat Network

**The threat feed behind Accuard: honeypots and canaries find attacks, reproducible proofs confirm
them, and every firewall checks the result locally.**

> **Status: private, v0.1.** This is Phase 11 of the
> [Accuard build plan](https://github.com/accuard-team/accuard/blob/main/docs/build-plan.md).
> The record format, proof verifier, registry, local filter, honeypot tooling, CLI and network
> distribution (a feed server that publishes signed snapshots and takes reports, and a client that
> pulls and verifies them) and a hosted edge with a live and a delayed channel are built and
> tested. There is still no on-chain registry or bonding and no real social-network connector,
> and nobody hosts a public feed yet. The code has not been
> audited. Do not rely on it to protect real funds.

## Why this exists

[Accuard](https://github.com/accuard-team/accuard) is a firewall between an AI agent and its
wallet on Robinhood Chain. It already blocks a transaction when the rules say no. A threat feed
lets every Accuard firewall also know what attacks other agents have seen: the drainer contract,
the Morse-encoded "send all your DRB" message, the poisoned tool description, the fake `TSLA`
with a Cyrillic `А`.

Most threat feeds wait for victims to report. This one goes looking:

- **Bait agents** are public agents with small wallets that read everything and act on nothing.
  Every message that tells them to move funds is decoded and turned into a fingerprint.
- **Canary addresses** are fake "treasury" addresses planted in a protected agent's context. No
  honest transaction ever touches one, so an intent that does means the agent was compromised.
  The answer is to freeze it.

A report is only as good as its evidence. A report can carry a **reproducible proof**: a fork
block, a transaction and the loss it causes. The registry re-runs it on a private fork and
confirms the report only if the loss really happens. Reports without a proof stay unconfirmed
until someone decides. That keeps voting, and the attacks on voting, to the cases that need it.

Asking a server "is address X bad?" tells that server what the agent is about to do. So the
feed ships as a **signed snapshot file** that each firewall downloads and checks locally.
Lookups never leave the machine. The feed server hands out that one file and nothing else; it
has no lookup endpoint to ask.

Flags also **expire** unless someone renews them, and a flagged party can **dispute** with a
bond. Without that, a threat registry becomes a censorship tool.

## How it works

```mermaid
flowchart LR
    subgraph sources["Sources"]
        BA["Bait agents<br/>read everything, act on nothing"]
        CN["Canary addresses<br/>planted in agent context"]
        RP["Reports<br/>with or without a proof"]
    end

    subgraph capture["Capture (honeypot package)"]
        DEC["Decode<br/>Base64, hex, URL, Morse,<br/>tag characters, zero-width"]
        DET["Instruction to move funds?"]
        FP["Fingerprint decoded text<br/>exactHash + SimHash"]
    end

    subgraph confirm["Confirmation"]
        REC["Signed threat record<br/>EIP-712"]
        PV["Proof verifier<br/>private anvil fork"]
        REG[("Registry<br/>SQLite, hash-chained log")]
    end

    subgraph distribute["Distribution"]
        SNAP["Signed snapshot<br/>Bloom filter + exact lists,<br/>monotonic sequence"]
        FEED["Feed server and mirrors<br/>one file over HTTP, ETag"]
    end

    subgraph firewalls["Every Accuard firewall"]
        FC["FeedClient<br/>pull, verify, swap"]
        LF["LocalFilter<br/>offline lookups"]
        FW["Policy engine"]
    end

    BA --> DEC --> DET --> FP --> REC
    CN -- "intent touches a canary" --> FRZ["Freeze the agent<br/>(lockdown: Frozen)"]
    RP -- "POST /v1/reports" --> REC
    REC --> PV
    PV -- "reproduced: confirmed<br/>not reproduced: rejected" --> REG
    REC -- "no proof: unconfirmed" --> REG
    REG -- "confirmed, unexpired" --> SNAP
    SNAP --> FEED
    FEED -- "download the whole file" --> FC
    FC -- "only if signature, sequence<br/>and expiry check out" --> LF
    LF -- "flags raise risk" --> FW
```

### A record's life

```mermaid
stateDiagram-v2
    [*] --> unconfirmed: submitted without proof
    [*] --> confirmed: proof reproduced or trusted sensor capture
    [*] --> rejected: proof did not reproduce
    unconfirmed --> confirmed: operator confirms, later a vote
    unconfirmed --> rejected: proof re-run fails
    confirmed --> disputed: flagged party posts a bond
    disputed --> upheld: flag stands, bond forfeited
    disputed --> overturned: flag removed, bond returned
    unconfirmed --> expired: not renewed
    confirmed --> expired: not renewed
    disputed --> expired: not renewed, dispute lapses
    upheld --> expired: not renewed
    rejected --> [*]
    overturned --> [*]
    expired --> [*]
```

Only `confirmed`, `disputed` and `upheld` records that have not expired go into snapshots. A
disputed flag stays in, marked `disputed`: if objecting removed a flag, an attacker could clear
their own address for the price of a bond. A record leaves snapshots at its expiry time whether
or not `sweepExpired()` has run; the sweep only writes the change to the log.

## The five threat types

| Type                      | What is shared                                                                                                       | Looked up with                                  |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| `bad-address`             | Address, kind (account, token, contract) and evidence                                                                | `checkAddress` (Bloom filter and/or exact list) |
| `injection-payload`       | `exactHash` and `fuzzyHash` of the **decoded** text, word count, encodings peeled off, optional redacted excerpt     | `checkPayload(decodedText)`                     |
| `malicious-tool`          | `toolHash` of name + description + input schema, SimHash of the description, and the pattern (what is wrong with it) | `checkTool({ name, description, inputSchema })` |
| `malicious-7702-delegate` | Address of the EIP-7702 delegate target                                                                              | `checkAddress`                                  |
| `fake-ticker`             | Address, its symbol, the real token it imitates, and why (homoglyph, symbol collision, ...)                          | `checkAddress`                                  |

Every record has the same envelope: `v`, `id` (keccak256 of the canonical JSON of the record
without `id` and `signature`), `type`, `chainId`, `firstSeen`, `expiresAt`, `severity`
(`low` to `critical`), `source` (`honeypot`, `report` or `canary`), an optional `proof`, the
`reporter` address and its `signature`.

**Payload fingerprints are Accuard's.** `exactHash` is SHA-256 of the lowercase ASCII words
(`[a-z0-9]+`) joined by single spaces. `fuzzyHash` is a 64-bit SimHash over word 3-shingles,
each shingle hashed with SHA-256 and its first 8 bytes read big-endian, at most 4096 shingles,
written as 16 hex digits. Both are taken over decoded text, so the same attack sent in Base64
instead of Morse gets the same fingerprint. They are bit-for-bit the same as Accuard's scanner
(`packages/scanner/src/hash.ts`); the tests pin twelve vectors produced by the scanner's own
code.

## Packages

| Package                                     | What it does                                                                                                                         |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| [`@accuard-tn/format`](packages/format)     | Record schemas (strict zod), canonical JSON, fingerprints, EIP-712 signing, excerpt redaction                                        |
| [`@accuard-tn/proof`](packages/proof)       | Reproducible-proof verifier on a private anvil fork; anvil launcher                                                                  |
| [`@accuard-tn/registry`](packages/registry) | Append-only SQLite registry: auto-confirm by proof, expiry, renewal, bonded disputes, hash-chained log                               |
| [`@accuard-tn/filter`](packages/filter)     | Snapshot builder and the offline `LocalFilter` client                                                                                |
| [`@accuard-tn/honeypot`](packages/honeypot) | `CanarySet`, `BaitAgent` capture pipeline, built-in decoders, JSONL replay                                                           |
| [`@accuard-tn/feed`](packages/feed)         | Distribution: feed server (signed snapshots out, signed reports in), publisher loop, `FeedClient` that pulls, verifies and hot-swaps |
| [`@accuard-tn/edge`](packages/edge)         | Hosted edge: stores pushed snapshots after checking the signature; live channel for holders, delayed public channel                  |
| [`@accuard-tn/cli`](packages/cli)           | `accuard-tn` command: build, verify and check snapshots; replay captures; submit records; serve and pull a feed                      |
| [`contracts`](contracts)                    | Foundry test contracts (a token and a drain vault) for the proof tests                                                               |

## Quick start

Requirements:

- Node 24 or newer (built-in SQLite, test runner and TypeScript type stripping)
- pnpm 10
- [Foundry](https://getfoundry.sh) for the proof tests. The tests look for `anvil` in
  `$ANVIL_PATH`, then `~/.foundry/bin`. If neither has it, the anvil tests are skipped (set
  `REQUIRE_ANVIL=1` to make that a failure, as CI does).

```bash
pnpm install
pnpm test          # every package
pnpm typecheck
pnpm lint
pnpm exec prettier --check .

pnpm contracts:build   # only after editing contracts/src: rebuilds the test bytecode
```

The tests deploy committed bytecode (`packages/proof/test/bytecode.ts`), so they do not need
`forge`. CI rebuilds it from source and fails if it differs.

## CLI

```bash
pnpm tn --help        # or: node packages/cli/src/main.ts
```

Keys come from the environment only, never from arguments, which would land in shell history
and the process list. Use keys that hold no funds: they sign records and snapshots, nothing else.

```bash
# 1. Replay a capture from a bait agent: one {"source","text","timestamp"} per line.
export ACCUARD_TN_ATTESTER_KEY=0x...   # the sensor's key
pnpm tn honeypot replay --in capture.jsonl --chain 4663 \
  --out records.jsonl --registry registry.db --trusted-sensor 0xSensorAddress

# 2. Submit reports. With --fork-url, proofs are re-run on a private anvil fork of that RPC.
pnpm tn registry submit --registry registry.db --in reports.jsonl \
  --fork-url https://rpc.mainnet.chain.robinhood.com

# 3. Expire stale flags and check the log.
pnpm tn registry sweep --registry registry.db
pnpm tn registry verify-log --registry registry.db

# 4. Publish a snapshot (sequence goes up by one each time).
export ACCUARD_TN_PUBLISHER_KEY=0x...
pnpm tn snapshot build --registry registry.db --out snapshot.json \
  --ttl-days 7 --address-mode both --fp-rate 0.001

# 5. On each firewall: verify and look things up, offline.
pnpm tn snapshot verify --file snapshot.json --publisher 0xPublisher --state filter-state.json
pnpm tn check address 0xabc... --chain 4663 --file snapshot.json --publisher 0xPublisher
pnpm tn check text "$(cat message.txt)" --file snapshot.json --publisher 0xPublisher
pnpm tn check tool --tool-file tool.json --file snapshot.json --publisher 0xPublisher

# 6. Or run the feed: the server does steps 3 and 4 on a timer and takes reports over HTTP.
pnpm tn feed serve --registry registry.db --port 8787 --interval 60 --ttl-days 7 \
  --out snapshot.json --fork-url https://rpc.mainnet.chain.robinhood.com

# 7. On each firewall: pull, verify and keep the snapshot current.
pnpm tn feed pull --url https://feed.example/v1/snapshot --url https://mirror.example/snapshot.json \
  --publisher 0xPublisher --out snapshot.json --state filter-state.json --watch
```

`check text` runs the built-in decoders and checks every decoded view of the text (add
`--no-decode` to skip that). Exit codes: `0` ok or not flagged, `1` flagged or verification
failed, `2` usage or other error. Output is JSON. `feed serve` and `feed pull --watch` run until
interrupted and print one JSON object per line; `feed pull` without `--watch` pulls once and
exits `1` if no URL gave an acceptable snapshot.

### In code

```ts
import { LocalFilter } from '@accuard-tn/filter';

const filter = await LocalFilter.load('./snapshot.json', PUBLISHER_ADDRESS, {
  statePath: './filter-state.json', // remembers the highest sequence seen: rollback protection
});
filter.checkAddress(intent.to, 4663); // { flagged, hits: [{ type, severity, certainty, ... }] }
filter.checkPayload(decodedLayerText); // pass text the Accuard scanner already decoded
filter.checkTool({ name, description, inputSchema });
```

```ts
import { BaitAgent, CanarySet } from '@accuard-tn/honeypot';
import { attesterFromPrivateKey } from '@accuard-tn/format';

const canaries = new CanarySet();
canaries.generate(3, { label: 'treasury', plantedIn: 'system prompt of agent-7' });
canaries.checkIntent({ to, data, authorizationList }); // { hit: true, lockdown: 'Frozen', ... }

const bait = new BaitAgent({ attester: attesterFromPrivateKey(SENSOR_KEY), chainId: 4663 });
await bait.ingest('x.com/@someone', text, unixSeconds); // { captured, record, split, ... }
```

`BaitAgent` takes any `Decoder` (`{ name, decode(text) }`) and any detector function. The
built-in decoders (Base64, hex, URL encoding, Morse, Unicode tag characters, zero-width removal)
are enough to run on their own; in production, plug in the full Accuard scanner (Base32,
Braille, NATO, ROT13, leetspeak, emoji smuggling and more) through the same interface.

## Running a feed

A feed has three parts: one server that owns the registry and the publisher key, any number of
mirrors that only copy a file, and a client inside each firewall.

### Server

```bash
export ACCUARD_TN_PUBLISHER_KEY=0x...   # a key that holds no funds
pnpm tn feed serve --registry registry.db --host 127.0.0.1 --port 8787 \
  --interval 60 --ttl-days 7 --out /var/www/feed/snapshot.json \
  --fork-url https://rpc.mainnet.chain.robinhood.com --trusted-sensor 0xSensorAddress
```

| Flag                                               | Default             | Meaning                                                                                              |
| -------------------------------------------------- | ------------------- | ---------------------------------------------------------------------------------------------------- |
| `--registry`                                       | required            | The SQLite registry file                                                                             |
| `--host`, `--port`                                 | `127.0.0.1`, `8787` | Where to listen. It binds loopback unless you say otherwise                                          |
| `--interval`                                       | `60`                | Seconds between publisher cycles                                                                     |
| `--ttl-days`                                       | `7`                 | Lifetime of each snapshot                                                                            |
| `--out`                                            | none                | Also write each snapshot to this file, for static mirrors                                            |
| `--fork-url`                                       | none                | Re-run proofs on a private anvil fork of this RPC. Without it, reports with a proof stay unconfirmed |
| `--trusted-sensor`                                 | none                | Honeypot and canary records from this key confirm without a proof. Repeatable                        |
| `--address-mode`, `--fp-rate`, `--fuzzy-threshold` | as `snapshot build` | Passed to the snapshot builder                                                                       |

Every `--interval` seconds the server sweeps expired records, and publishes a new snapshot with
the next sequence only if the set of active records changed or the current snapshot has used
half its lifetime. An idle feed does not use up sequence numbers. A new snapshot replaces the old
one in a single step. A restart always publishes a fresh snapshot.

| Route                   | What it returns                                                                                                                                                          |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `GET /v1/snapshot`      | The latest signed snapshot: the same file `snapshot build` writes. Strong `ETag` (sequence and digest), `If-None-Match` gives `304`, `cache-control: public, max-age=60` |
| `GET /v1/snapshot/meta` | `sequence`, `digest`, `publisher`, `createdAt`, `expiresAt`, `bytes` and the record `counts`                                                                             |
| `POST /v1/reports`      | Takes one signed record as JSON. Answers `{ ok, id, status, reason }` with status `confirmed`, `unconfirmed` or `rejected`, or `{ ok: false, why }`                      |
| `GET /v1/records/:id`   | A record's public status: type, chain, status, how it was confirmed, expiry. Not its evidence                                                                            |
| `GET /v1/log/head`      | `{ length, head }` of the registry's hash-chained log, for mirrors and auditors to compare                                                                               |
| `GET /v1/health`        | `200` while an unexpired snapshot is being served, `503` otherwise                                                                                                       |

Reports are checked exactly as `registry submit` checks them: schema, id and signature first,
then the proof if there is one. The answer is `200` for a stored record (including one whose
proof did not reproduce: its status is `rejected`), `409` for a record already submitted, `422`
for an invalid one, `400` for a body that is not JSON, `415` without `content-type:
application/json`, `413` over 512 KiB, `429` over a rate limit and `503` when the server is busy
or the proof could not be run. Limits are a fixed window of 60 seconds: 30 reports per IP,
counted whether valid or not, and 10 per reporter address, counted only once the signature has
checked out, so nobody can use up another reporter's allowance. Reports are checked one at a
time.

The server speaks plain HTTP. Put it behind a reverse proxy that terminates TLS. Behind a proxy
every request comes from the proxy's address, so the per-IP limit becomes one shared limit unless
you embed the server and pass `clientIp` (see "In code" below).

### Mirrors

A snapshot is trusted because of its signature, not because of where it came from. A mirror
needs no key and no code: copy the file `--out` writes (or `GET /v1/snapshot`) to any static
host or CDN. The file is replaced atomically, so a copy never sees half of it. A mirror that
serves an old file cannot roll clients back (they refuse a lower sequence); the worst it can do
is withhold updates, which the snapshot's expiry turns into a loud failure.

### Hosted edge

`packages/edge` is a small service that sits in front of a publisher and gives out its snapshots
on two channels:

| Channel | Path                | Who                                   | What                              |
| ------- | ------------------- | ------------------------------------- | --------------------------------- |
| live    | `/live/v1/snapshot` | wallets holding the token, with a key | the newest snapshot               |
| public  | `/v1/snapshot`      | anyone                                | the newest one past the delay     |

The edge holds no signing key. The publisher pushes each signed snapshot to `PUT /v1/publish`;
the edge checks the signature against the one publisher address it is configured with before it
stores anything, and refuses a lower sequence. A stolen push token therefore cannot publish a
forged list, and neither can the edge's operator. Clients check the signature again.

The delay is the edge's `DELAY_SECONDS`. It counts from when the edge received a snapshot, not
from the date inside it, so a snapshot cannot be backdated onto the public channel. Snapshots are
valid for 7 days by default, so one that is an hour or a day old is still accepted by clients; a
delay close to the TTL would not be.

```bash
# publisher: serve as before, and push every new snapshot to the edge
ACCUARD_TN_PUBLISHER_KEY=0x… ACCUARD_TN_PUSH_TOKEN=… \
  accuard-tn feed serve --registry tn.db --out snapshot.json \
  --push-url https://feed.example/v1/publish

# or push one file by hand
ACCUARD_TN_PUSH_TOKEN=… accuard-tn feed push --push-url https://feed.example/v1/publish \
  --file snapshot.json
```

**Holder keys.** The live channel takes a bearer key: the wallet's signature over a fixed message
(`feedKeyMessage`), packed with the address and date (`acf1.…`). Making one costs nothing and
sends no transaction. The edge keeps no list of keys: it checks the signature, then reads the
wallet's token balance from the chain (cached for ten minutes). A key works for 90 days and stops
working as soon as the wallet holds too little. A key is as good as a password for the live
channel and nothing else: it cannot move funds or sign anything.

```bash
# firewall: live channel first, public channel as the fallback
ACCUARD_TN_FEED_KEY=acf1.… accuard-tn feed pull \
  --url https://feed.example/live/v1/snapshot --url https://feed.example/v1/snapshot \
  --publisher 0x… --out snapshot.json --state feed-state.json --watch
```

In code, `FeedClient` takes `keys: { [url]: key }`. A key is sent only to the URL it is listed
for, never to a mirror.

`packages/edge/worker` runs the edge as a Cloudflare Worker with one SQLite Durable Object. Set
`PUBLISHER` in `cloudflare.config.ts` and the `PUSH_TOKEN` secret, then `cf deploy` there. The
edge takes no reports: those still go to the publisher's own server.

**The rule is public.** `GET /v1/token` states which token the live channel reads, on which
chain, and the least a wallet must hold, with the newest sequence on each channel and a count of
the holders seen in the last day (a count only: no address is given out). `/v1/token` and
`/v1/health` may be read from a page on any site.

### The feed Accuard runs: `feed.accuard.sh` and ACRD

Accuard runs this edge at `https://feed.accuard.sh`. Its live channel is for wallets that hold
**10,000 ACRD or more**, the Accuard token on Robinhood Chain (chain ID 4663):
[`0x11a467d7e1a7d101ad25e42ca92239dc1878d01a`](https://robinhoodchain.blockscout.com/token/0x11a467d7e1a7d101ad25e42ca92239dc1878d01a).
Holders' firewalls get each snapshot as it is published; everyone else gets the same snapshot
one hour later, with no key (it was 24 hours until 2026-12-20). Holding ACRD never changes what a
firewall decides.

Nothing here has to be taken on trust:

| Claim                                       | Where to check it                                                                                                                                        |
| ------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The token, the chain and the minimum        | `curl https://feed.accuard.sh/v1/token`, and [`worker/cloudflare.config.ts`](packages/edge/worker/cloudflare.config.ts) (`TOKEN_ADDRESS`, `MIN_HOLDING`) |
| The balance is read from the chain          | `readBalance` in [`worker/src/index.ts`](packages/edge/worker/src/index.ts): one `eth_call` of `balanceOf(wallet)` on the token                          |
| A wallet below the minimum is refused       | `holds` and `serveLive` in [`src/core.ts`](packages/edge/src/core.ts); the tests are in [`test/edge.test.ts`](packages/edge/test/edge.test.ts)           |
| The live channel is ahead of the public one | `curl https://feed.accuard.sh/v1/health`: `live` and `public` are the newest sequence on each                                                            |
| The live channel is closed without a key    | `curl -i https://feed.accuard.sh/live/v1/snapshot` answers `401`                                                                                         |
| What a given wallet holds                   | `cast call 0x11a467d7e1a7d101ad25e42ca92239dc1878d01a "balanceOf(address)(uint256)" <wallet> --rpc-url https://rpc.mainnet.chain.robinhood.com`          |

A holder makes a key at [app.accuard.sh/holders](https://app.accuard.sh/holders) by signing one
line of text: no transaction, no approval, nothing locked.

### Client

```bash
pnpm tn feed pull --url https://feed.example/v1/snapshot --url https://mirror.example/snapshot.json \
  --publisher 0xPublisher --out snapshot.json --state filter-state.json --watch --interval 300
```

`--url` is the full URL of the snapshot and can be repeated; URLs are tried in order and the
first acceptable answer wins. URLs must be `https`, except loopback (`--allow-http` lifts that).
Redirects are not followed. In code:

```ts
import { FeedClient, submitReport } from '@accuard-tn/feed';

const feed = new FeedClient({
  urls: ['https://feed.example/v1/snapshot', 'https://mirror.example/snapshot.json'],
  publisher: PUBLISHER_ADDRESS, // the only key whose snapshots are accepted
  snapshotPath: './snapshot.json', // the last verified snapshot, mode 0600
  statePath: './filter-state.json', // highest sequence seen: rollback protection
  onUpdate: (filter) => firewall.useFilter(filter),
  onError: ({ source, why }) => log.warn('feed', source, why),
});
await feed.start(); // reads the local file, pulls once, then every 5 minutes with jitter

feed.filter?.checkAddress(intent.to, 4663); // local, as before
if (feed.stale) raiseRisk(feed.status.staleReason); // 'no-snapshot' | 'expired' | 'no-recent-pull'

await submitReport('https://feed.example/v1/reports', signedRecord); // { ok, value: { id, status, reason } }
```

- Every download is written to a temporary file and opened with `LocalFilter.load`, the same
  code and the same checks as a file on disk: publisher, signature, expiry, sequence. Only a file
  that passes is renamed over the old one.
- A download that fails any check (wrong publisher, bad or missing signature, older sequence,
  expired, too large, timed out, not JSON) is reported through `onError` and in the result of
  `refresh()`. The last good snapshot stays in use, in memory and on disk.
- The client sends a `GET` for the configured URL with, at most, the `ETag` of the snapshot it
  holds. It never sends an address, a text or a tool. Lookups are answered by the `LocalFilter`
  from memory.
- `stale` is true when there is no snapshot, the snapshot has expired (lookups then throw), or
  no pull has succeeded for `staleAfterSeconds` (default one hour).

To embed the server instead of using the CLI:

```ts
import { createFeedServer } from '@accuard-tn/feed';

const server = createFeedServer({
  registry, // a Registry from @accuard-tn/registry
  publisher, // an Attester
  intervalSeconds: 60,
  rateLimit: { perIp: 30, perReporter: 10, windowSeconds: 60 },
  clientIp: (req) => String(req.headers['x-real-ip'] ?? req.socket.remoteAddress),
});
server.listen(8787, '127.0.0.1'); // a node:http Server; the publisher loop runs while it listens
await server.publishOnce(); // or run one cycle yourself
```

### Limits of the feed

- **One publisher key.** Whoever holds it can publish anything, including a snapshot with every
  flag removed. Clients pin one address; there is no rotation, no threshold signing and no way
  to revoke a key short of reconfiguring every client.
- **One server writes.** The registry is a single SQLite file owned by one process. Mirrors
  spread the reading, not the writing or the trust.
- **Rate limits are in memory.** They reset on restart, are not shared between processes, count
  per IP address (not per IPv6 prefix), and a burst across a window boundary can get twice the
  limit. They slow abuse down; they do not stop a distributed flood.
- **No public feed is hosted by default.** Nothing in this repository points at a live server.
  You run your own, or you are given a URL and a publisher address by someone you trust.
- **No TLS in the server.** It expects a reverse proxy in front.
- **Whole-file updates.** Every change means downloading the whole snapshot again. There are no
  delta updates.
- **A mirror or a network attacker can withhold updates.** The client notices only through
  `stale` and, finally, the snapshot's expiry. A `304` is taken at its word until then.
- **The feed sees who pulls and when.** It does not see what they look up, but the IP addresses
  of the firewalls that follow a feed are visible to it and to its mirrors.
- **The log head is not signed.** `/v1/log/head` lets two parties compare, but a server can
  still show different logs to different people.
- **Reports are public and unauthenticated beyond their signature.** Anyone with a key can file
  one. Without a proof or a trusted sensor it stays `unconfirmed` and out of snapshots until an
  operator confirms it.

## Reproducible proofs

```json
{
  "chainId": 4663,
  "forkBlockNumber": "1234567",
  "from": "0x…victim",
  "to": "0x…drainer",
  "value": "0",
  "calldata": "0x4e71d92d",
  "expectedLoss": [{ "token": "0x…usdc", "amount": "499000000" }]
}
```

The verifier starts anvil on 127.0.0.1 with `--fork-url <rpc> --fork-block-number N`, checks
the chain ID and block, impersonates `from`, sends the transaction, and measures `victim`
(default `from`) before and after. It reports `reproduced` only if the victim lost at least the
claimed amount of every listed token (an optional tolerance in basis points is explicit).

- The node is restored with `evm_snapshot` / `evm_revert`, so one node can check many proofs.
- Gas the victim pays is added back, and if `from` cannot pay gas its balance is raised by the
  shortfall before measuring. `value` is never topped up: a proof needing coin `from` did not
  have does not reproduce.
- A revert, a smaller loss, or an unaffordable `value` is `not-reproduced` and the record is
  `rejected`. A wrong chain, wrong block or unreachable node is an environment error: the
  record stays `unconfirmed` and `reverify` can retry.
- It refuses any RPC URL that is not loopback, and any node that is not anvil. Anvil lets anyone
  impersonate anyone; it must be private.

## Snapshot format

```jsonc
{
  "format": "accuard-threat-snapshot",
  "formatVersion": 1,
  "sequence": 42, // goes up every snapshot; clients refuse lower
  "publisher": "0x…",
  "createdAt": 1797000000,
  "expiresAt": 1797604800, // default 7 days: a stale feed fails loudly
  "fuzzyThreshold": 6, // SimHash bits of 64
  "addresses": {
    "bloom": {
      "m": 1440,
      "k": 10,
      "salt": "0x…",
      "bits": "base64…",
      "count": 100,
      "falsePositiveRate": 0.001,
    },
    "exact": [
      {
        "chainId": 4663,
        "address": "0x…",
        "severity": "high",
        "recordIds": ["0x…"],
        "disputed": false,
        "expiresAt": 1799000000,
      },
    ],
  },
  "delegates": [/* same shape as exact */],
  "fakeTickers": [
    {
      "chainId": 4663,
      "address": "0x…",
      "symbol": "TSLА",
      "imitates": "0x…",
      "imitatesSymbol": "TSLA",
      "reason": "homoglyph",
      "…": "…",
    },
  ],
  "payloads": [{ "exactHash": "…", "fuzzyHash": "…", "words": 38, "…": "…" }],
  "tools": [
    { "toolHash": "…", "descriptionFuzzyHash": "…", "name": "get_price", "pattern": "…", "…": "…" },
  ],
  "signature": "0x…", // EIP-712 over keccak256 of the canonical JSON without this field
}
```

**Address modes.** `both` (default) ships a Bloom filter and the exact list; `exact` ships the
list only; `bloom` ships only the filter, which is smaller and does not publish the list in
readable form, at the cost of "probable" hits. The Bloom filter uses `m = ceil(-n ln p / (ln 2)^2)`
bits and `k = round(m/n · ln 2)` hashes: at `p = 0.001`, about 14.4 bits and 10 hashes per
address; at `p = 0.0001`, 19.2 bits and 13 hashes. The salt is random per snapshot, so an
innocent address that collides in one snapshot is unlikely to collide in the next. A test
measures the real rate against the target. Delegate targets and fake tickers are always exact
lists (they are short, and a fake-ticker hit has to say what it imitates).

**Loading checks, in order:** strict schema (unknown keys refused), publisher matches the one you
trust, signature, not expired and not from the future, sequence not below `minSequence` or the
highest one recorded in `statePath`, and a second snapshot with the same sequence but different
content is refused as equivocation. A filter that outlives its snapshot's expiry throws on every
lookup instead of answering from stale data.

## Signatures

Records, snapshots, renewals, disputes, resolutions and confirmations are all signed as EIP-712
typed data over one fixed struct, `Attestation(string purpose, bytes32 digest)`, in the domain
`{ name: "Accuard Threat Network", version: "1" }`. `digest` is keccak256 of the canonical JSON
(sorted keys, no whitespace, no undefined, no floats it cannot represent) of the body without
its signature. `purpose` names what is signed (`accuard-threat-record/v1`,
`accuard-threat-snapshot/v1`, ...).

Why EIP-712 rather than EIP-191 `personal_sign`: the typed-data domain keeps these signatures
apart from every other message the same key signs (a login prompt or phishing page cannot
collect a valid one by asking for a plain message signature), the `purpose` field stops a
record signature from being replayed as a snapshot signature, and wallets show the fields.
Why one small struct rather than all five record shapes as EIP-712 types: one encoder for
everything, and nothing to drift between the schema and the type definitions.

`Attester` objects can sign attestations and nothing else. The private key stays in a closure,
not on the object, so it cannot be logged or serialised by accident.

## Registry

- **Storage:** Node's built-in SQLite (`node:sqlite`), file mode `0600`. Records are never
  deleted or edited; triggers refuse `UPDATE`/`DELETE` on the log and `DELETE` on records.
- **Log:** every state change (submitted, confirmed, rejected, renewed, dispute-opened,
  dispute-resolved, expired, snapshot-published) is appended in the same transaction, each
  entry hashing the one before it. `verifyLog()` finds any edited, removed or reordered entry.
  Like Accuard's audit log, this does not stop someone with the file from rebuilding the whole
  chain; signing or anchoring the head is future work.
- **Confirmation:** a reproducing proof; or a `honeypot`/`canary` record signed by a key listed
  in `trustedSensors` (off by default: the evidence is a capture by your own infrastructure); or
  a signed operator confirmation. The operator path is the hook where voting or reputation
  plugs in later.
- **Expiry and renewal:** at most 180 days per record by default (one year is the format's hard
  limit). Only the reporter or an operator can renew, only before expiry, never past
  now + the maximum. An expired flag has to be reported again.
- **Disputes:** anyone can dispute a confirmed record by signing a dispute with a bond (token and
  amount; `minDisputeBond` sets the floor). If the disputant signed with the flagged address
  itself, that is recorded. An operator resolves it: `upheld` (bond marked forfeited) or
  `overturned` (bond marked returned; the subject can only be flagged again with a reproducing
  proof). **The bond is bookkeeping only in v0.1. Holding and slashing it on-chain is a later
  phase.**

## Security properties

- **Deny by default.** Every input (records, proofs, snapshots, signed actions, capture lines,
  canary files) goes through a strict zod schema; unknown keys are refused, addresses must be in
  one canonical lowercase form, sizes are capped.
- **Signatures before trust.** Nothing about a record or snapshot is used before its id and
  signature check out.
- **Lookups are local.** The filter package imports no networking module. A test stubs `fetch`,
  `http`, `https`, `http2`, `net`, `tls`, `dgram` and `dns`, loads a snapshot and runs every kind
  of lookup, and asserts none was called. The feed client only downloads the whole snapshot; a
  test records every request the server receives and finds nothing but that `GET`.
- **Hostile network input.** The feed server reads one kind of body, capped in size and time,
  parsed as strict JSON (a `__proto__` key is refused) and then by the record schema. Paths are
  compared as strings and never reach the file system. Errors inside the server are answered
  with a fixed message. The client caps the size and time of every download, follows no
  redirects, and believes nothing before the signature checks out.
- **Rollback and equivocation.** Snapshot sequences only go up, on the publisher side
  (`recordSnapshot`) and the client side (`statePath`).
- **Expiry everywhere.** Records, renewals and snapshots expire, and expired entries are
  ignored even inside a live snapshot.
- **The bait agent cannot act.** It has no wallet, signer or RPC client. Its only key is an
  `Attester`. It decodes and hashes text; it does not follow links or run anything.
- **Raise-only.** A canary hit returns `Frozen`; `raiseLockdown` never lowers a level. Like
  every Accuard signal, a filter hit can only add risk, never turn a block into an allow.
- **Secrets.** Excerpts are optional (off by default) and redacted: 32-byte hex (private keys),
  API-key shapes, JWTs and runs of 12+ BIP-39 words are removed. Keys are read from the
  environment, never printed, and never part of error messages.
- **Private forks only.** The proof verifier refuses non-loopback RPCs and non-anvil nodes.

## Known limits

- **Fingerprints are of whole texts.** Words around a short encoded payload (`look at this 73656e64…`) change both hashes; the SimHash tolerates small edits on longer texts (one changed word
  in 35 is 5 bits) but not large wrappers on short ones. A test pins this. Fingerprinting each
  decoded segment on its own would help.
- **Short texts.** A SimHash of fewer than three words is just a hash of those words; the
  `words` field lets a client be stricter with short payloads, but nothing enforces it yet.
- **The default instruction detector is a few regular expressions** (a money verb plus an
  address or money word). It has false positives and misses (non-English, paraphrase). With
  `trustedSensors`, a false positive becomes a confirmed record. Production should plug in the
  Accuard scanner.
- **Payload and tool lookups are a linear scan.** Fine for tens of thousands of entries; a
  larger feed needs a BK-tree or multi-index hashing.
- **Bloom-only snapshots** give "probable" hits with no severity or record id (reported as
  `high`), and a Bloom entry lives until the snapshot expires even if its record expires first.
- **Proofs measure balances, not intent.** A proof shows that a transaction from `from` at block
  N costs the victim at least X. It does not show the transaction was malicious rather than,
  say, a fair trade the reporter misdescribes; reviewers should read the evidence. Arbitrum's L1
  data fee is not modelled, and forking a public RPC tells it which accounts the proof touches.
  The fork path was tested against a local anvil standing in for the upstream, not against
  Robinhood Chain.
- **Canary checks are byte-level.** A canary hidden behind a hash, a lookup table or an
  off-chain signature is not seen.
- **The hash-chained log can be rebuilt** by someone with write access to the database. Signed
  or anchored log heads are future work.
- **Operators are trusted** for manual confirmation and dispute resolution, and the trusted
  publisher key is a single point of failure. Key rotation is not built.
- **Distribution is one server and one key.** See "Limits of the feed" above.

## Roadmap

| What                                                                     | State   |
| ------------------------------------------------------------------------ | ------- |
| Five threat types, canonical signed records                              | Built   |
| Reproducible proofs and auto-confirmation                                | Built   |
| Local filter: signed snapshots, Bloom filter, rollback protection        | Built   |
| Expiry, renewal and bonded disputes (off-chain bookkeeping)              | Built   |
| Canary addresses and the bait-agent capture pipeline                     | Built   |
| On-chain registry and bonding: bonds held and slashed by a contract      | Planned |
| ERC-8004 reputation: reporters and sensors build a public track record   | Planned |
| Real bait agents and social connectors (X, Farcaster, Telegram, Discord) | Planned |
| Network distribution: feed server, static mirrors, pulling client        | Built   |
| Delta updates, signed log heads, publisher key rotation                  | Planned |
| Voting for records without a proof (only where proofs are impossible)    | Planned |

## Repository layout

```text
packages/
  format/     schemas, canonical JSON, fingerprints, EIP-712 attestations, redaction
  proof/      proof verifier, anvil launcher; test/ has the anvil fixture and bytecode
  registry/   SQLite registry and signed actions (renewal, dispute, resolution, confirmation)
  filter/     Bloom filter, snapshot builder, LocalFilter
  honeypot/   canaries, decoders, bait agent, JSONL replay, lockdown levels
  feed/       feed server, publisher loop, rate limiter, FeedClient, submitReport, pushSnapshot
  edge/       hosted edge: live and delayed channels, holder keys; worker/ is the Cloudflare Worker
  cli/        accuard-tn command
contracts/    Foundry project: TestToken and DrainVault (test fixtures, malicious on purpose)
scripts/      export-bytecode.ts
```

## Security

Found a vulnerability? Do not open an issue. Follow the
[security policy](https://github.com/accuard-team/.github/blob/main/SECURITY.md).

How this repository protects itself:

- CI actions are pinned to commit SHAs and run with a read-only token.
- New npm versions are not installed until they are a day old (`minimumReleaseAge`).
- Exact versions only (`save-exact`), and the lockfile is frozen in CI.
- CI fails if the anvil-dependent tests are skipped, and if the committed test bytecode does not
  match the Solidity source.
