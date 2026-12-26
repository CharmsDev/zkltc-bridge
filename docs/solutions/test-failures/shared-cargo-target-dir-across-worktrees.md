---
title: A shared CARGO_TARGET_DIR across git worktrees runs another worktree's test binary
date: 2026-12-26
category: test-failures
module: Cargo workspace builds and tests
problem_type: test_failure
component: development_workflow
symptoms:
  - "`cargo test` in a worktree prints no `Compiling zkltc_bridge` line for that worktree"
  - A broken change passes, and a correct worktree fails after another worktree builds
  - The reported test count does not match the tests in the tree
  - Mutation runs report survivors that a real build of the mutant kills
root_cause: test_isolation
resolution_type: environment_setup
severity: high
framework_version: cargo 1.101.0
retire_when: "Stable cargo detects changed sources by checksum instead of mtime, or hashes path packages by absolute path. Check the cargo changelog, then rerun the reproduction script in this doc and see whether step 2 still passes."
tags: [cargo, cargo-target-dir, git-worktree, false-pass, fingerprint, parallel-agents]
---

# A shared CARGO_TARGET_DIR across git worktrees runs another worktree's test binary

## Problem

During the canister work in [PR #2](https://github.com/CharmsDev/zkltc-bridge/pull/2), several git worktrees of this repository built into one `CARGO_TARGET_DIR` to save build time and memory. Cargo gives a workspace member the same artifact directory in every worktree. So `cargo test` in one worktree can run the binary that another worktree built. A change can pass without being compiled, and a correct worktree can fail on another worktree's code.

## Symptoms

- `cargo test` prints no `Compiling zkltc_bridge v0.1.0 (<this worktree>/canister)` line, and the `Running unittests` line names a binary that another worktree also runs.
- One worktree's `cargo test … eth::` ran the binary that another worktree had built for its `fees::` tests. It printed `0 passed; 62 filtered out` and exited 0.
- Another worktree's `cargo test` printed 64 `zkltc_bridge` tests. That worktree had 7.
- A mutation pass reported 11 survivors that were never compiled. A rerun that compiled each mutant killed them.

## What didn't work

- Relying on cargo's lock on the target directory. The lock makes one build wait for another. It does not give each worktree its own artifacts, so every worktree still writes the same `zkltc_bridge` slot.
- Reading the exit code and the `test result:` line. Both looked normal in every false pass above.

## Solution

Give each worktree its own target directory. Cargo's default is `target/` at the workspace root, which is inside the worktree. Remove the override in every shell that builds a worktree:

```bash
unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR
```

Also remove any `build.target-dir` key from `$CARGO_HOME/config.toml` and from any `.cargo/config.toml` in or above the worktree. Cargo still reads the legacy extensionless names, `$CARGO_HOME/config` and `.cargo/config`, so check those too.

In each verification script, prove that the run compiled this worktree. Touch the crate root so cargo recompiles it. Then fail the script when the log has no `Compiling` or `Checking` line for this worktree's `canister/`:

```bash
set -o pipefail
root=$(git rev-parse --show-toplevel)
touch "$root/canister/src/lib.rs"
log=$(mktemp)
cargo test --locked --workspace 2>&1 | tee "$log" || exit 1
grep -qF -e "Compiling zkltc_bridge v0.1.0 ($root/canister)" \
	-e "Checking zkltc_bridge v0.1.0 ($root/canister)" "$log" ||
	{ echo "zkltc_bridge was not compiled from $root" >&2; exit 1; }
```

If memory is too tight for one target directory per worktree, a per-package profile override is a fallback. It changes the unit hash of one crate, so that crate builds into its own slot and the dependencies stay shared:

```bash
cargo test --config 'profile.dev.package.zkltc_bridge.codegen-units=7'
```

Use a value that no other worktree uses. Set it for each profile you build, `dev` and `release`. Set it for each workspace member whose code differs between worktrees. A worktree that omits the flag shares the slot again, so keep the guard above in this mode too.

## Why this works

Two cargo rules cause the failure.

1. The unit hash does not depend on where the workspace is. Cargo names a unit's directory from a hash of its package ID. For a path package inside the workspace, `SourceId::stable_hash` hashes the path relative to the workspace root. Its doc comment says "Remove the workspace prefix, so the same source will give the same hash in different locations" ([`source_id.rs`](https://github.com/rust-lang/cargo/blob/547f5f31a464845475af9b51faf3260e3c292762/src/workspace/source_id.rs#L565-L577)). The fingerprint also tracks only the "Target src path relative to ws" ([`fingerprint/mod.rs`](https://github.com/rust-lang/cargo/blob/547f5f31a464845475af9b51faf3260e3c292762/src/compiler/fingerprint/mod.rs#L82)). So in a shared target directory, every worktree maps `zkltc_bridge` to one `debug/build/zkltc_bridge/<hash>/` directory.
2. Cargo decides freshness by mtime. It compares each source file in the unit's dep-info list with the mtime of the dep-info file. "If any input files are missing, or are newer than the dep-info, then the unit is dirty" ([`fingerprint/mod.rs`](https://github.com/rust-lang/cargo/blob/547f5f31a464845475af9b51faf3260e3c292762/src/compiler/fingerprint/mod.rs#L29-L34)). The dep-info lists paths relative to the workspace, such as `canister/src/lib.rs`. So cargo compares this worktree's files with the time that another worktree last built the slot. A file that changed before that build looks fresh, and cargo runs the other worktree's binary.

A separate target directory per worktree removes the shared slot. Each worktree then has its own dep-info file to compare against. The hash stays the same, but it names a directory in a different `target/`.

A toy workspace reproduced the failure with cargo 1.101.0. Worktrees `a` and `b` came from one commit. In `b`, `value()` returns 2 and the test still asserts 1, so `b` must fail. Both worktrees used one `CARGO_TARGET_DIR`. Worktree `b` was edited before step 1.

| Step | Run | Compiled | Result |
| --- | --- | --- | --- |
| 1 | `cargo test` in `a` | `a` | Pass. Correct. |
| 2 | `cargo test` in `b` | nothing | Pass. Wrong, it ran the binary from step 1. |
| 3 | `touch` the `lib.rs` of `b`, then `cargo test` in `b` | `b` | Fail. Correct. |
| 4 | `cargo test` in `a` | nothing | Fail. Wrong, it ran the binary from step 3. |
| 5 | `cargo test --config 'profile.dev.package.demo.codegen-units=7'` in `b` | `b`, into a new hash | Fail. Correct. |
| 6 and 7 | `cargo test` in each worktree with `CARGO_TARGET_DIR` unset | each worktree | `a` passes and `b` fails. Correct. |

Steps 1 to 4 all ran `debug/build/demo/6749a2ebc668cf08/out/demo-6749a2ebc668cf08`. A second run, where `b` was edited after the build in `a`, recompiled `b` and failed correctly. Then `a`, unchanged, failed on the binary of `b`. Only changes older than the slot's last build go unseen.

This repository behaves the same way. Two worktrees of `main` at different paths both built `zkltc_bridge` into one `debug/build/zkltc_bridge/<hash>/` directory of the shared target directory.

To rerun the experiment, run this script with a cargo that supports edition 2024. Each `cargo test` prints which worktree it compiled, if any, and the test result:

```bash
set -u
base=$(mktemp -d)
mkdir -p "$base/repo/canister/src" && cd "$base/repo" && git init -q
printf '[workspace]\nmembers = ["canister"]\nresolver = "3"\n' >Cargo.toml
printf '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2024"\n' >canister/Cargo.toml
printf 'pub fn value() -> u32 {\n    1\n}\n\n#[test]\nfn value_is_one() {\n    assert_eq!(value(), 1);\n}\n' >canister/src/lib.rs
git add -A && git -c user.name=x -c user.email=x@x commit -qm init
git worktree add -q "$base/a" -b a && git worktree add -q "$base/b" -b b
printf 'pub fn value() -> u32 {\n    2\n}\n\n#[test]\nfn value_is_one() {\n    assert_eq!(value(), 1);\n}\n' >"$base/b/canister/src/lib.rs"
sleep 1.1
export CARGO_TARGET_DIR=$base/shared
for tree in a b; do
	echo "== cargo test in $tree"
	(cd "$base/$tree" && cargo test 2>&1) | grep -E 'Compiling|Running|^test result: .* [1-9][0-9]* (passed|failed)'
done
```

Step 2 is the `b` run. It prints no `Compiling` line and reports `1 passed`.

## Prevention

- Keep `CARGO_TARGET_DIR` unset in every shell that builds a worktree. Put `unset CARGO_TARGET_DIR` at the top of each verification script, and in the instructions for each parallel agent that works in its own worktree.
- Count a test result only when its log shows `Compiling` or `Checking zkltc_bridge v0.1.0 (<this worktree>/canister)`. The guard in the solution enforces this.
- Compare the reported test count with the tests in the tree when a result is surprising.
- Expect the same false results from any tool that runs cargo in a shared target directory, mutation testing included.

## Related issues

- [PR #2](https://github.com/CharmsDev/zkltc-bridge/pull/2) is the canister work where this happened. It is open as of this writing.
- The cargo [build cache reference](https://doc.rust-lang.org/cargo/reference/build-cache.html) and the [`build.target-dir` setting](https://doc.rust-lang.org/cargo/reference/config.html#buildtarget-dir) describe how cargo picks the target directory.
