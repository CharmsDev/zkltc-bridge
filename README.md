# zkltc-bridge
Litecoin–Ethereum (LTC &lt;-> zkLTC) bridge powered by Charms v16 and ICP threshold custody

The bridge is not live. This repository holds the design and a buildable scaffold. No component holds keys or moves funds yet. [DESIGN.md](DESIGN.md) describes the bridge this scaffold grows into.

The user pays one fee out of the bridged amount. Let `c` be the order's `total_cost`. Below `1000*c` the fee is `5*c`. From `1000*c` through `2000*c` the fee is 0.5% of the amount. Above `2000*c` the fee is `10*c` plus 0.25% of the excess. There is no minimum amount. An order opens when the amount covers the fee and leaves the payout dust.

## Layout

| Path | Contents |
| --- | --- |
| `canister/` | `bridge` canister (Rust). Owns all bridge state and keys. |
| `relayer/` | Stateless Cloudflare Worker (Rust, workers-rs). Moves data between Litecoin, Ethereum, and the canister. |
| `ui/` | Static Vite and TypeScript site, served by the `ui` asset canister. |
| `icp.yaml` | icp-cli project: both canisters and their install arguments per environment. |
| `.github/workflows/ci.yml` | CI for the canister, relayer, UI, and a local icp-cli deploy. |

## Develop

Toolchains: Rust 1.101.0 (`rust-toolchain.toml`), Node 26.15.1 (`.nvmrc`), [icp-cli](https://github.com/dfinity/icp-cli) 1.11.0, and `ic-wasm` 1.0.0.

```bash
cargo test --locked
cargo test --locked --manifest-path relayer/Cargo.toml
npm --prefix ui ci
npm --prefix ui test
npm --prefix ui run build
```

Run both canisters on a local network:

```bash
icp network start -d
icp deploy --yes
icp canister call bridge config '()' --query
```

The UI is then at `http://<ui canister id>.localhost:8000/`, where `icp canister status ui --id-only` prints the id.

Set `VITE_RELAYER_ORIGIN` to the relayer origin before `npm run build --prefix ui` (or before `icp deploy`) so the UI can `POST /destinations`. Leave it unset until the relayer is deployed. The deposit address still comes from `open_route`.
