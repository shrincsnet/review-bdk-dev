# Verification & Combined Compatibility — `shrincsnet/bdk-dev`

Pinned commit: `88a2202a87c4cce92db474c5c0c4997ada2d4cab`

## Per-Proposal Sandbox Checks

| Branch | Files changed | Lines (+/-) | Command | Result |
| --- | --- | --- | --- | --- |
| `proposal/separate-example-state-dir` | 2 | +85/-3 | `cargo test --workspace` | PASS |

## 3-Way Combined Merge Check

- Status: **CLEAN**
- Detail: All 1 proposal branches combined cleanly onto pinned main (2 total files touched).
- Combined changed files (2): `examples/p2mr_signet.rs`, `src/shrincs/state.rs`
