---
title: workers-rs 0.10 pulls in wasm-bindgen 0.2.131, which breaks ark-ff 0.6 on wasm32
date: 2026-12-26
category: build-errors
module: Cloudflare relayer (relayer/)
problem_type: build_error
component: development_workflow
symptoms:
  - "`error[E0283]: type annotations needed` in `ark-ff-0.6.0/src/fields/fft_friendly.rs:135`, only for `--target wasm32-unknown-unknown`"
  - "The note lists `impl core::cmp::PartialOrd<wasm_bindgen::safe_integer::SafeInteger<u64>> for u64` next to core's impl"
  - Native `cargo test` of the same crate still passes
  - "`worker-build` 0.10 refuses `worker` 0.9 with `Unsupported version worker@0.9.0`"
root_cause: wrong_api
resolution_type: dependency_update
severity: high
framework_version: worker 0.10.0, wasm-bindgen 0.2.131, ark-ff 0.6.0, rust 1.101.0
retire_when: "ark-ff releases a version whose fft_friendly.rs annotates the `TWO_ADICITY.into()` comparison, or wasm-bindgen drops the `PartialOrd<SafeInteger<T>> for T` impls. Check by bumping `worker` to the newest release in a scratch copy of relayer/ and running `cargo check --release --target wasm32-unknown-unknown`."
tags: [workers-rs, wasm-bindgen, ark-ff, wasm32, type-inference, worker-build, charms]
---

# workers-rs 0.10 pulls in wasm-bindgen 0.2.131, which breaks ark-ff 0.6 on wasm32

## Problem

The relayer is a workers-rs Worker that links `charms-client`, which always builds `ark-ff` 0.6. With `worker` 0.10 the wasm32 build fails inside `ark-ff`, a crate the relayer never names, so nothing in the error points at the Worker dependency that caused it.

## Symptoms

```text
error[E0283]: type annotations needed
   --> ark-ff-0.6.0/src/fields/fft_friendly.rs:135:67
    |
135 |             if n != size || log_size_of_group > Self::TWO_ADICITY.into() {
    |                                               -                   ^^^^
    = note: multiple `impl`s satisfying `u64: core::cmp::PartialOrd<_>` found in the following crates: `core`, `wasm_bindgen`:
            - impl core::cmp::PartialOrd for u64;
            - impl core::cmp::PartialOrd<wasm_bindgen::safe_integer::SafeInteger<u64>> for u64;
```

Native builds of the same tree compile, so `cargo test` stays green and only the wasm32 clippy, `worker-build`, or `wrangler deploy` fails.

## What didn't work

- Keeping `worker` 0.10 and pinning `wasm-bindgen` to 0.2.130. `worker` 0.10 requires `wasm-bindgen` 0.2.131, so the pin does not resolve.
- Moving `worker` back to 0.9 but keeping `worker-build` 0.10. `worker-build` checks the lockfile and requires `worker` at `^` its own minor version, so it stops with `Unsupported version worker@0.9.0`.
- Relying on the lockfile alone. `worker` 0.9 asks for `wasm-bindgen` `^0.2.130`, so any networked `cargo update`, including the one that adds a path dependency in `pocket-tests/`, resolves 0.2.131 again. Native pocket-tests then build fine and hide it.

## Solution

Hold the Worker stack one minor version back and pin `wasm-bindgen` exactly, in `relayer/Cargo.toml`:

```toml
wasm-bindgen = "=0.2.130"
worker = { version = "0.9.0", default-features = false }
```

Install the matching build tool everywhere it runs: the `[build]` command in `relayer/wrangler.toml` and the relayer job in `.github/workflows/ci.yml` both use `cargo install --locked --version '=0.9.0' worker-build`. On a bare Linux host, that install compiles `openssl-sys` through `ureq`'s `native-tls` feature, so it needs `pkg-config` and `libssl-dev` (`apt-get update && apt-get install -y pkg-config libssl-dev`). GitHub's Ubuntu runners already have both.

## Why this works

`wasm-bindgen` 0.2.131 adds `SafeInteger`, and with it `impl PartialEq<SafeInteger<T>> for T` and `impl PartialOrd<SafeInteger<T>> for T` for the primitive integers, in its `safe_integer` module. Once those exist, `u64 > x.into()` no longer has one candidate target type for `into()`, and inference fails with E0283. The impls only matter where `wasm-bindgen` is linked into the same crate graph as `ark-ff`, which for the relayer is the wasm32 build. `wasm-bindgen` 0.2.130 has no `SafeInteger`, so `ark-ff` infers `u64` again.

## Prevention

- Run `cargo clippy --locked --release --target wasm32-unknown-unknown -- -D warnings` in relayer/ after every dependency change. CI does, but a native-only local check passes.
- Bump `worker`, `worker-build`, and `wasm-bindgen` together, and only after the scratch check in `retire_when` passes.

## Related issues

- The relayer PR that added the pin and this doc.
