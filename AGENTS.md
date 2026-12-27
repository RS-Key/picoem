<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Working on the RS-Key fork of picoem

Read [Cargo.toml](Cargo.toml), the affected crate and its nearest tests.
[CLAUDE.md](CLAUDE.md) describes the execution models and harnesses.
Confirm feature support against the checkout and the consuming project's
actual dependency revision.

## Where a change belongs

- [picoem-common](crates/picoem-common/) owns shared memory, clock and
  execution primitives. Check both chips when changing shared behavior.
- [rp2350-emu](crates/rp2350-emu/) and [rp2040-emu](crates/rp2040-emu/)
  own their CPU, bus and peripheral behavior. Keep the board's firmware,
  desktop interface and user profiles in the applications that use them.
- [picoem-devices](crates/picoem-devices/) contains external device models.
  [picoem-harness](crates/picoem-harness/) contains comparison tools.

## Working discipline

- **Define the observable result.** Trace the public entry point to its owner
  and callers. State assumptions that affect the outcome. Resolve ambiguity
  about compatibility, data loss or permissions before changing behavior.
- **Keep the diff surgical.** Check the working tree first. Preserve unrelated
  edits. Separate refactoring from behavior changes. For a shared contract,
  check every reader and writer, including older persisted data.
- **Prove the fix.** Start with the smallest failing case through the affected
  interface. Read the assertion and confirm it fails for the reported reason.
  Keep a regression test that fails if the fix is removed. For a new guard,
  pass a deliberately bad input through the command or CI step that calls it.
- **Report evidence.** Match the relevant CI checks. Give the commands, results
  and untested cases. Distinguish a build from a runtime test. Keep changes
  local unless the maintainer explicitly requests a commit, push or release.

## Code style

- **KISS and YAGNI.** Use the smallest change that covers the whole contract,
  including reset and error paths. Follow existing patterns. Add a
  configuration option or abstraction only when a current caller needs it.
- **DRY.** Give each shared rule, limit and status mapping one owner. Use
  domain names and units for constants. Derive expected test values
  from the contract so the same bug cannot change both sides of a test.
- **Model state explicitly.** Use enums for peripheral states and named bit
  fields for register layouts. Test invalid transitions, reset during an
  operation and guest writes while a device is busy.
- **Make effects visible.** Separate address decoding from device access.
  Keep formatting free of bus transactions. Name state changes explicitly.
  Preserve the cause of an error and test any intentional fallback.
- **Keep modules focused.** Put a new peripheral beside the other device
  models. Explain a constraint or design decision in at most three lines
  per comment. Move longer explanations into the relevant guide.
- **Justify dependencies.** Check the license, build hooks and lockfile impact.
  Preserve attribution and follow nearby SPDX headers for new source files.

## Preserve hardware behavior

- Name the chip, register, access width and reference for a change. Check
  reset values, reserved bits and read or write side effects as applicable.
  Derive timing from the modeled clock. Track simulated cycles separately
  from elapsed host time.
- Keep observable effects of MMIO reads explicit. A debugger inspecting a
  register must not accidentally acknowledge an interrupt or drain a FIFO.
  Check the first boundary before and after a timer expires or an IRQ fires.
- Compare optimized and reference paths on the same initial state. Record
  a small reproducible input for a mismatch. For performance claims give
  the workload, build profile, host, timing mode and repeated results.
- Keep host input bounds checks active in release builds. Explain the
  invariants at unsafe sites. Real boards and debug probes require explicit
  authorization. Keep probe identifiers and raw device dumps out of reports.

## Local checks

```sh
cargo test --locked -p picoem-common
cargo test --locked -p rp2350-emu
cargo test --locked -p rp2040-emu
cargo build --release --locked
```

Use [the workspace manifest](Cargo.toml) to select additional packages.
The default members exclude `epio-sys`, which needs Clang and its vendored
submodules. Report which model and execution mode you exercised. A host
test alone cannot establish equivalence to silicon.

Preserve the terms in [NOTICE](NOTICE), [CONTRIBUTING.md](CONTRIBUTING.md)
and the affected package and file headers. Keep upstream attribution,
the AGPL terms of the modified crates and the Boot ROM license intact.
