import { bindings, defineConfig, exports } from 'cf/config';
import * as entrypoint from './src/index.ts' with { type: 'cf-worker' };

// The hosted edge of the Accuard threat feed, at feed.accuard.sh.
// Deploy: `npm install && cf deploy` in this folder. Set the PUSH_TOKEN secret first.
export default defineConfig({
  worker: {
    name: 'accuard-feed',
    compatibilityDate: '2026-12-16',
    // The snapshot code hashes with node:crypto.
    compatibilityFlags: ['nodejs_compat'],
    entrypoint,
    domains: ['feed.accuard.sh'],
    workersDev: false,
    observability: { enabled: true },
    env: {
      // The address that signs snapshots. Firewalls pin the same one.
      PUBLISHER: bindings.text(
        process.env.FEED_PUBLISHER ?? '0x32082cBc95090A660da4079409De2Aba58b44dB7',
      ),
      // The public channel runs an hour behind the live one.
      DELAY_SECONDS: bindings.text(process.env.FEED_DELAY_SECONDS ?? '3600'),
      // ACRD on Robinhood Chain; the live channel is for wallets holding 10,000 or more.
      TOKEN_ADDRESS: bindings.text(
        process.env.FEED_TOKEN_ADDRESS ?? '0x11a467d7e1a7d101ad25e42ca92239dc1878d01a',
      ),
      TOKEN_RPC: bindings.text(
        process.env.FEED_TOKEN_RPC ?? 'https://rpc.mainnet.chain.robinhood.com',
      ),
      TOKEN_SYMBOL: bindings.text('ACRD'),
      TOKEN_CHAIN_ID: bindings.text('4663'),
      MIN_HOLDING: bindings.text('10000'),
      PUSH_TOKEN: bindings.secret(),
      // Balances are read through the app, which the public RPC does not turn away.
      BALANCE_URL: bindings.text('https://app.accuard.sh/svc/balance'),
      BALANCE_TOKEN: bindings.secret(),
    },
    exports: {
      default: exports.worker(),
      FeedEdge: exports.durableObject({ storage: 'sqlite' }),
    },
  },
});
