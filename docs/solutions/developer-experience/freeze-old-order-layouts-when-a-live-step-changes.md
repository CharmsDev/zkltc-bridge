---
title: Freeze every old Order layout when a live step shape changes
date: 2026-12-28
category: developer-experience
module: bridge canister stable memory
problem_type: developer_experience
component: development_workflow
severity: high
applies_when:
  - A stored record already has a version on main, and a later change alters a field inside that record
  - An older version reused the live type for a nested enum that the new change also alters
symptoms:
  - An upgrade from the wasm on main fails to decode orders the old canister wrote
  - V1 fixtures still decode ToEth steps and fail on ToLtc Delivered
tags: [stable-memory, candid, order-version, upgrade, rebase]
---

# Freeze every old Order layout when a live step shape changes

## Context

Stored records are Candid enums whose variant order is the version. `main` after [PR #24](https://github.com/CharmsDev/zkltc-bridge/pull/24) already writes `Order` as V2. [PR #26](https://github.com/CharmsDev/zkltc-bridge/pull/26) changes `ToEthStep::Delivered` and `ToLtcStep::Delivered`. Writing the new layout as V2 would make the decoder read main's V2 bytes as the new type.

V1 also stored `StepV1::ToLtc` as the live `ToLtcStep`. That was safe while ToLtc stayed the same. Once `ToLtcStep::Delivered` changed, leaving V1 pointed at the live type made every old ToLtc record fail to decode, including records whose ToEth layout V1 had already frozen.

## Guidance

Add a new current version. Keep a private copy of every layout already written to stable memory, including nested enums the old version borrowed from the live type.

```rust
Order => StoredOrder { V3 from V1(OrderV1), V2(OrderV2) },
```

`OrderV2` matches the layout main writes: parallel Lock and Recover, and Delivered as `{ claim, spent_at }` or `{ unlock: LtcFinal }`. Decode converts those Delivered records to the settled V3 shape. `ToLtcStepV1` holds the pre-delivery Litecoin steps so both V1 and V2 can still read them.

Check the fixtures main already committed (`order_v1_*.hex`, `order_v2_*.hex`) decode to the converted current orders, and write `order_v3_*.hex` for the new layout.

## Applicability

Use this whenever a later branch changes a stored step after an earlier branch has already shipped a new version of the same record. Reusing the version number, or leaving an old version pointed at the live nested type, breaks the upgrade from the wasm that is already on main.
