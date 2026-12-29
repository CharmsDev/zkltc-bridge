# zkLTC bridge relayer

A Rust Cloudflare Worker that moves evidence and signed transactions between Litecoin, Ethereum, teeVM, and the `bridge` canister. It holds no keys that move funds, and its only state is caches in Workers KV: untrusted destination hints with their list cursor, and the unsigned bytes of each Litecoin variant it builds. Every cron tick rebuilds its view from the canister and the chains, and the canister checks everything the relayer sends before it signs. Every canister method the relayer calls is idempotent, so two relayers can run at once.

## One tick

`relay::invoke` builds every client over one subrequest budget, then `engine::tick` runs these in order. A failed action is logged and the tick goes on; a spent budget ends it.

1. Read the canister's config, controls, light client, fees, routes, orders, and treasury, and the Litecoin tip from `finality_litecoin`.
2. Submit beacon light client updates, prove the proxy's implementation slot when the canister needs it, and post fee inputs when none are posted, the posted ones are past half their maximum age, or one has moved by 10%.
3. Credit Litecoin deposit outputs after one confirmation, and treasury outputs after 24 blocks on top. Credit zkLTC UTXOs at Ethereum deposit addresses (`utxosOf` at the light client's block, with `eth_getProof`). Drop a Litecoin credit whose transaction is no longer confirmed, unless a lock that spends it already holds an input signature or its assembled transaction. Inspect a bounded window of signed locks. If such a lock still has confirmed deposits and at least one deposit is gone, sign and broadcast a recovery sweep of those survivors, raise the sweep fee when the current rate outbids it, and prove the sweep after 24 blocks. Recovery does not wait for the placeholder proof. Open orders for held deposits that now reach the minimum.
4. Drive every order: on a ToEth Lock, sign and broadcast the placeholder, and once Ethereum accepts that broadcast, build, prove, sign, and broadcast the Litecoin lock in the same tick, without waiting for placeholder finality. After `sign_eth` the relayer reads the order again so the lock miner fee uses the gas that signature charged. Prove the placeholder with `prove_eth` once its nonce confirms; sign and broadcast claims and beam-outs; report a claim or unlock delivered after one confirmation; build, prove, and publish unlock spells, keep unsigned bytes, get them signed, and broadcast them; finish signing a partly signed variant from its kept bytes; submit finality proofs; certify beam-outs. After Delivered, rebroadcast the included delivery transaction if a reorg drops it, and settle treasury and anchors at finality. An unlock rest scroll is a candidate only after that unlock has settled. A controller can call `reset_delivery` to return an unsettled Delivered order to Claim or Unlock so the relayer can sign a replacement.
5. Walk the gas wallet's unconfirmed nonces: rebroadcast each one's newest cancel, then its newest variant, sign a replacement once current fees outbid the stuck ones by the canister's margin, and cancel a nonce stuck for 30 minutes that cannot be replaced.
6. Take the next 1,000 destination hints, continuing the KV listing where the last tick stopped. Remove up to 100 of those whose route the canister now stores, watch the deposit addresses of the others, and credit their confirmed deposits with the hinted destination, which stores the route. Orders those credits open are driven next tick.

## Destination hints

`open_route` writes nothing, so the canister stores a route only at its first credit, when the relayer names the route's destination. The UI sends each destination it opens a route to with `POST /destinations`. DESIGN.md (Relayer) pins the request, the responses, and CORS. The relayer calls `open_route` itself and keeps `deposit address -> destination` in the `HINTS` KV namespace for 30 days from the last request. A hint is untrusted: the canister derives the deposit address from the destination again.

```bash
curl -X POST https://<worker host>/destinations -H 'Content-Type: application/json' \
  -d '{"Ethereum": "0x..."}'
# {"deposit_address":"ltc1q...","destination":"0x..."}
```

Hint keys start with `hint:`, and each tick lists only that prefix. The same namespace keeps the list cursor where the next tick's hints start, under `cursor`, and the unsigned bytes of each Litecoin variant the relayer builds, under `tx:<txid>`, for 30 days. The canister signs a variant's inputs in batches, so when a tick ends partway, the next tick sends the same bytes and the canister signs only what is missing.

Spells are proven on teeVM with the `charms` library and the relayer's ICP identity, and published to `charms_blobs` through a cycles wallet. The zkLTC app's wasm is downloaded from `ZKLTC_APP_WASM_URL` only when a tick proves, and must hash to the bridge's `zkltc_vk`.

## Configure and deploy

`wrangler.toml` lists every var and secret. Set the secrets, deploy, and allow-list the principal that `GET /health` reports.

Build with `CHARMS_V16_PINS_FILE` set. A runtime `CHARMS_V16_PINS` var exceeds the Cloudflare 5.1 KB limit. The Ethereum RPC must answer `eth_getLogs` under a 10-block range. The relayer Charms revision must match the guest.

```bash
npx wrangler secret put RELAYER_IDENTITY   # hex Ed25519 seed: head -c 32 /dev/urandom | xxd -p -c 64
npx wrangler secret put ETHEREUM_RPC_URL
npx wrangler secret put BEACON_API_URL
npx wrangler deploy --keep-vars --var BRIDGE_CANISTER_ID:<bridge id>
curl https://<worker host>/health
icp canister call bridge set_relayers '(vec { principal "<relayer_principal>" })'
```

`wrangler deploy --keep-vars` keeps dashboard vars `BRIDGE_CANISTER_ID`, `CYCLES_WALLET_ID`, and `ZKLTC_APP_WASM_URL`. Without `--keep-vars`, a deploy drops those vars.

`wrangler deploy` creates the `HINTS` namespace on its first deploy. Anyone can call `POST /destinations`, and each call costs the canister one `open_route` update and the relayer a KV write, so put a Cloudflare rate limiting rule on that path.

The relayer needs Workers Paid: a tick can make thousands of subrequests, proving needs more than the default 30 seconds of CPU (`[limits] cpu_ms`), and the release bundle is 7.9 MB, 2.9 MB gzipped. teeVM bills the relayer's principal for every run, so its ledger account needs credit.

## Test

```bash
cargo test --locked
cargo clippy --locked --release --target wasm32-unknown-unknown -- -D warnings
```

`engine` tests run whole ticks against in-memory fakes of every port, and the fake bridge applies the canister's rules to what the relayer sends. `pocket-tests/tests/pocket_ic/engine.rs` runs the same engine against the real canister on PocketIC, with simulated chains and the fixture prover, through both order flows.
