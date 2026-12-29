# zkLTC bridge

Litecoin and Ethereum bridge for LTC and zkLTC, powered by Charms v16 and ICP threshold custody.

The bridge is live on mainnet. [DESIGN.md](DESIGN.md) describes the flows, fees, and custody rules.

The user pays one fee out of the bridged amount. Let `c` be the order's `total_cost`. Below `1000*c` the fee is `5*c`. From `1000*c` through `2000*c` the fee is 0.5% of the amount. Above `2000*c` the fee is `10*c` plus 0.25% of the excess. There is no minimum amount. An order opens when the amount covers the fee and leaves the payout dust.

## Live deployment

| Piece | Value |
| --- | --- |
| Bridge canister | `qg3zf-4qaaa-aaaao-qqq6q-cai` |
| UI canister | `qb27r-riaaa-aaaao-qqq6a-cai` ([https://ltc-eth.charms.dev](https://ltc-eth.charms.dev), [https://qb27r-riaaa-aaaao-qqq6a-cai.icp0.io](https://qb27r-riaaa-aaaao-qqq6a-cai.icp0.io)) |
| zkLTC wasm | [https://qb27r-riaaa-aaaao-qqq6a-cai.icp0.io/zkltc.wasm](https://qb27r-riaaa-aaaao-qqq6a-cai.icp0.io/zkltc.wasm). SHA-256 `1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3`, equal to the zkLTC vk. Source file `ui/public/zkltc.wasm`. |
| Litecoin PNG | [https://ltc-eth.charms.dev/litecoin.png](https://ltc-eth.charms.dev/litecoin.png). SHA-256 `346df2d7dde34e046dc1e7579cd48cc18bf9cb767e3e467f130e35c10358bd79`. Source file `ui/public/litecoin.png`. This file must not change. |
| Relayer Worker | `zkltc-bridge-relayer` at [https://bridge-relayer.charms.dev](https://bridge-relayer.charms.dev). Cron every minute. |
| Relayer cycles wallet | `k26bi-uqaaa-aaaak-qzqoq-cai`. Pays `charms_blobs` when the relayer publishes a spell. |
| Relayer wasm URL | `https://qb27r-riaaa-aaaao-qqq6a-cai.icp0.io/zkltc.wasm` |
| Treasury LTC address | `ltc1q5ryemkl792tvsuxefpw6g739pxh7vqj6e6aw3n` |
| ETH gas wallet | `0x7A24E450039640A00C431050Bb60b8733D20FeB9` |
| zkLTC identity | `aa7fb464aca7d20ebf1edd5f6a5f0a0f17ce447cea851d3a09ff9cb1817f79e6` |
| Charms v16 proxy | `0x7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0` |

The treasury address and the gas wallet are derived from the bridge canister's threshold key. `controls` returns the derived public keys.

`GET /health` on the relayer reports the bridge canister id and the relayer principal.

## zkLTC app identity

The zkLTC token is the Charms app `t/<identity>/<vk>`, and its scrolls are `s/<identity>/<vk>`.

- Identity: `aa7fb464aca7d20ebf1edd5f6a5f0a0f17ce447cea851d3a09ff9cb1817f79e6`, the SHA-256 of the ASCII string `zkLTC` with no trailing newline.

  ```bash
  printf 'zkLTC' | sha256sum
  ```

  Charms apps often take the SHA-256 of a UTXO outpoint as their identity. zkLTC does not, because there is no reference NFT and the zkLTC contract never reads `app.identity`. The fixed string keeps the identity reproducible without a funding transaction.
- Verification key: `1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3`, the SHA-256 of the zkLTC wasm. It is the `zkltc_vk` init argument in `icp.yaml`.

The bridge canister stores the identity as the write-once `zkltc_identity` pin. The live canister has it set. The init args in `icp.yaml` still leave it null, so a fresh install needs an upgrade to pin it.

## Layout

| Path | Contents |
| --- | --- |
| `canister/` | `bridge` canister (Rust). Owns all bridge state and keys. |
| `relayer/` | Stateless Cloudflare Worker (Rust, workers-rs). Moves data between Litecoin, Ethereum, and the canister. |
| `ui/` | Static Vite and TypeScript site, served by the `ui` asset canister. `ui/public/litecoin.png` is the official Litecoin colour PNG. `ui/public/zkltc.wasm` is the zkLTC app the relayer fetches. `ui/public/og.png` is the 1200×630 dark social preview. The favicon files are the official LitVM icon. |
| `icp.yaml` | icp-cli project: both canisters and their install arguments per environment. |
| `.github/workflows/ci.yml` | CI for the canister, relayer, UI, and a local icp-cli deploy. |

## Develop

Toolchains: Rust 1.101.0 (`rust-toolchain.toml`), Node 26.15.1 (`.nvmrc`), [icp-cli](https://github.com/dfinity/icp-cli) 1.11.0, and `ic-wasm` 1.0.0.

Use icp-cli. Do not use `dfx`.

```bash
cargo test --locked
cargo test --locked --manifest-path relayer/Cargo.toml
npm --prefix ui ci
npm --prefix ui test
export VITE_RELAYER_ORIGIN=https://bridge-relayer.charms.dev
npm --prefix ui run build
```

Run both canisters on a local network:

```bash
icp network start -d
export VITE_RELAYER_ORIGIN=https://bridge-relayer.charms.dev
icp deploy --yes
icp canister call bridge config '()' --query
```

The UI is then at `http://<ui canister id>.localhost:8000/`, where `icp canister status ui --id-only` prints the id.

`npm run build --prefix ui` is a production build. It fails unless `VITE_RELAYER_ORIGIN` is `https://` plus a DNS hostname of letters, digits, and hyphens, with an optional numeric port, and with no path, query, or userinfo. That value is baked into the JS, and `ui/dist/_headers` `connect-src` must list it, or the postbuild check fails. For a local build without a relayer, run `npm run build:dev --prefix ui`, which is `vite build --mode development`. The deposit address still comes from `open_route`.

## Deploy

Do not deploy or upgrade from a docs change. These are the live steps.

Canisters use icp-cli, never `dfx`. The `ic` environment in `icp.yaml` holds the mainnet init args.

The UI is also served at [https://ltc-eth.charms.dev](https://ltc-eth.charms.dev). Keep `ui/public/.well-known/ic-domains` in the build. Vite copies `ui/public/` into `ui/dist`, and the canister serves that file as uploaded. A clean-checkout `icp sync ui` without the file drops the custom domain. No `.ic-assets.json5` is needed.

Keep `ui/public/og.png` in the build. The page sets `og:image` to `https://ltc-eth.charms.dev/og.png`. That file is the dark 1200×630 card. Keep the LitVM favicon files `favicon.ico`, `favicon-32.png`, `litvm-icon.svg`, `litvm-icon-light.svg`, and `apple-touch-icon.png` in `ui/public/` as well.

The zkLTC ERC-20 metadata on Ethereum points at `https://ltc-eth.charms.dev/litecoin.png`, with imageHash `346df2d7dde34e046dc1e7579cd48cc18bf9cb767e3e467f130e35c10358bd79`. Keep `ui/public/litecoin.png` in the build, byte-identical to that hash. This file must not change. A later UI deploy that drops or replaces it breaks that metadata.

`ui/public/zkltc-32.svg` is the 32×32 token logo served at `https://ltc-eth.charms.dev/zkltc-32.svg`. Keep that file byte-identical to the live bytes.

The relayer fetches the zkLTC app from `https://qb27r-riaaa-aaaao-qqq6a-cai.icp0.io/zkltc.wasm`. Keep `ui/public/zkltc.wasm` in the build. Vite copies `ui/public/` into `ui/dist`. `npm run build --prefix ui` fails unless `ui/dist/zkltc.wasm` is present and its SHA-256 is `1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3`. A clean-checkout `icp sync ui` without that file deletes `/zkltc.wasm` from the UI canister, and the relayer cannot prove.

Rebuild the wasm from [CharmsDev/zkltc](https://github.com/CharmsDev/zkltc) at `0695a990` with Rust 1.101.0 and the `wasm32-wasip1` target:

```bash
cargo build --locked --release --target wasm32-wasip1
sha256sum target/wasm32-wasip1/release/zkltc.wasm
```

The rebuilt file must match the pinned hash. Copy it to `ui/public/zkltc.wasm`.

Set `VITE_RELAYER_ORIGIN` to `https://bridge-relayer.charms.dev` before any production UI build. `npm run build --prefix ui` fails if that variable is missing or is not an https origin with a DNS hostname, an optional numeric port, and no path, query, or userinfo. `icp.yaml` runs that same build, so `icp deploy ui` and `icp deploy --yes` fail the same way. After a successful build, `ui/check-relayer-origin.mjs` fails if the JS bundle or `dist/_headers` `connect-src` does not contain the origin.

Build the UI with the relayer origin set, then sync the already built assets:

```bash
export VITE_RELAYER_ORIGIN=https://bridge-relayer.charms.dev
npm ci --prefix ui
npm run build --prefix ui
icp sync ui -e ic
```

`icp deploy ui -e ic` rebuilds from `icp.yaml`. Export `VITE_RELAYER_ORIGIN` first, or that deploy fails.

Deploy the relayer with Wrangler from `relayer/`. Set the secrets named in `relayer/wrangler.toml`. Do not put secret values in the repo or in docs.

The relayer build needs `CHARMS_V16_PINS_FILE` at build time. The same JSON as a runtime var exceeds the Cloudflare 5.1 KB limit.

Proving needs two vars. `ZKLTC_APP_WASM_URL` is the hosted zkLTC wasm. `CYCLES_WALLET_ID` is the wallet that pays `charms_blobs`. If the wasm URL is unset, the relayer still answers `/health` and can post fee inputs, but it proves nothing. If the wasm URL is set and the cycles wallet is unset, configuration fails.

The Ethereum RPC must work under a 10-block `eth_getLogs` range. The relayer and the guest Charms revisions must match.

```bash
npx wrangler deploy --keep-vars \
  --var BRIDGE_CANISTER_ID:qg3zf-4qaaa-aaaao-qqq6q-cai \
  --var CYCLES_WALLET_ID:k26bi-uqaaa-aaaak-qzqoq-cai \
  --var ZKLTC_APP_WASM_URL:https://qb27r-riaaa-aaaao-qqq6a-cai.icp0.io/zkltc.wasm
```

`wrangler deploy --keep-vars` keeps the dashboard vars `BRIDGE_CANISTER_ID`, `CYCLES_WALLET_ID`, and `ZKLTC_APP_WASM_URL`. Without `--keep-vars`, a deploy drops those vars.

## Contributors

Any PR that changes bridge behavior, fees, endpoints, or the deployment must update `DESIGN.md` and/or the README in the same PR.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).

Copyright (c) 2026 Charms Technology
