# Contributions

This is a personal project, published in case it's useful to others.
I'm happy to look at issues and pull requests, but I'm not making any
commitments about response times, triage, or whether things will get
merged or fixed. If you need certainty around a fix or feature, the
safest path is to fork — the dual MIT/Apache-2.0 license places no
obligations on you.

Contributions are dual-licensed as **MIT OR Apache-2.0** unless you
state otherwise. See `LICENSE-MIT` and `LICENSE-APACHE`.

## Pre-commit checks

Install [Betterleaks 2.0.3](https://github.com/betterleaks/betterleaks/releases/tag/v2.0.3)
on your PATH and enable the [hook](.githooks/pre-commit) once per clone.

```sh
git config --local core.hooksPath .githooks
git hook run pre-commit
```

The hook scans the staged snapshot for secrets, redacts findings and
checks the diff for whitespace errors. Unstaged edits stay out of the checks.

Fetch the locked dependencies with `cargo fetch --locked`. The hook
checks formatting on staged Rust files under `crates/`. It runs Clippy
and library tests for picoem-common, rp2040-emu and rp2350-emu.
Two exact fingerprints cover encoded flash algorithms in vendored
target descriptions.
