# zkltc-bridge
Litecoin–Ethereum (LTC &lt;-> zkLTC) bridge powered by Charms v16 and ICP threshold custody

The bridge is not live. This repository holds the design and a buildable scaffold. No component holds keys or moves funds yet. [DESIGN.md](DESIGN.md) describes the bridge this scaffold grows into.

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

## zkLTC app identity

The zkLTC token is the Charms app `t/<identity>/<vk>`, and its scrolls are `s/<identity>/<vk>`.

- **Identity:** `aa7fb464aca7d20ebf1edd5f6a5f0a0f17ce447cea851d3a09ff9cb1817f79e6`, the SHA-256 of the ASCII string `zkLTC` with no trailing newline:

  ```bash
  printf 'zkLTC' | sha256sum
  ```

  Charms apps often take the SHA-256 of a UTXO outpoint as their identity. zkLTC does not, because there is no reference NFT and the zkLTC contract never reads `app.identity`. The fixed string keeps the identity reproducible without a funding transaction.
- **Verification key:** `1cc52ae3ced5413dc0aed252a68f0b7f707cfbd8ab739b0bfba4f883013927c3`, the SHA-256 of the zkLTC wasm. It is the `zkltc_vk` init argument in `icp.yaml`.

The bridge canister stores the identity as the write-once `zkltc_identity` pin, set by the launch upgrade.
