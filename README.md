# Accuard Threat Network

**The threat feed behind Accuard: honeypots and canaries find attacks, reproducible proofs confirm
them, and every firewall checks the result locally.**

> **Status: private, v0.1.** This is Phase 11 of the
> [Accuard build plan](https://github.com/accuard-team/accuard/blob/main/docs/build-plan.md).
> The record format, proof verifier, registry, local filter, honeypot tooling and CLI are built
> and tested. There is no network distribution, no on-chain registry or bonding, and no real
> social-network connector yet. Do not rely on it to protect real funds.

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
Lookups never leave the machine.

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
    end

    subgraph firewalls["Every Accuard firewall"]
        LF["LocalFilter<br/>offline lookups"]
        FW["Policy engine"]
    end

    BA --> DEC --> DET --> FP --> REC
    CN -- "intent touches a canary" --> FRZ["Freeze the agent<br/>(lockdown: Frozen)"]
    RP --> REC
    REC --> PV
    PV -- "reproduced: confirmed<br/>not reproduced: rejected" --> REG
    REC -- "no proof: unconfirmed" --> REG
    REG -- "confirmed, unexpired" --> SNAP
    SNAP -- "download" --> LF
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

| Package                                     | What it does                                                                                           |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| [`@accuard-tn/format`](packages/format)     | Record schemas (strict zod), canonical JSON, fingerprints, EIP-712 signing, excerpt redaction          |
| [`@accuard-tn/proof`](packages/proof)       | Reproducible-proof verifier on a private anvil fork; anvil launcher                                    |
| [`@accuard-tn/registry`](packages/registry) | Append-only SQLite registry: auto-confirm by proof, expiry, renewal, bonded disputes, hash-chained log |
| [`@accuard-tn/filter`](packages/filter)     | Snapshot builder and the offline `LocalFilter` client                                                  |
| [`@accuard-tn/honeypot`](packages/honeypot) | `CanarySet`, `BaitAgent` capture pipeline, built-in decoders, JSONL replay                             |
| [`@accuard-tn/cli`](packages/cli)           | `accuard-tn` command: build, verify and check snapshots; replay captures; submit records               |
| [`contracts`](contracts)                    | Foundry test contracts (a token and a drain vault) for the proof tests                                 |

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
```

`check text` runs the built-in decoders and checks every decoded view of the text (add
`--no-decode` to skip that). Exit codes: `0` ok or not flagged, `1` flagged or verification
failed, `2` usage or other error. Output is JSON.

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
  of lookup, and asserts none was called.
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
- **No distribution channel.** Snapshots are files; how they reach firewalls is up to you.

## Roadmap

| What                                                                                    | State   |
| --------------------------------------------------------------------------------------- | ------- |
| Five threat types, canonical signed records                                             | Built   |
| Reproducible proofs and auto-confirmation                                               | Built   |
| Local filter: signed snapshots, Bloom filter, rollback protection                       | Built   |
| Expiry, renewal and bonded disputes (off-chain bookkeeping)                             | Built   |
| Canary addresses and the bait-agent capture pipeline                                    | Built   |
| On-chain registry and bonding: bonds held and slashed by a contract                     | Planned |
| ERC-8004 reputation: reporters and sensors build a public track record                  | Planned |
| Real bait agents and social connectors (X, Farcaster, Telegram, Discord)                | Planned |
| Network distribution: mirrored snapshots, delta updates, signed log heads, key rotation | Planned |
| Voting for records without a proof (only where proofs are impossible)                   | Planned |

## Repository layout

```text
packages/
  format/     schemas, canonical JSON, fingerprints, EIP-712 attestations, redaction
  proof/      proof verifier, anvil launcher; test/ has the anvil fixture and bytecode
  registry/   SQLite registry and signed actions (renewal, dispute, resolution, confirmation)
  filter/     Bloom filter, snapshot builder, LocalFilter
  honeypot/   canaries, decoders, bait agent, JSONL replay, lockdown levels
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
