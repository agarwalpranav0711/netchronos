# Contributing to NetChronos

Thanks for reading! NetChronos is engineered with strict safety and honesty invariants.

## Non-Negotiable Rules

1. **No extra `unsafe`:** `unsafe` is allowed **only** inside `crates/nc-ring` with a `// SAFETY:` invariant comment, and every `unsafe` change must pass `loom` and `Miri`. `crates/nc-parse` enforces `#![forbid(unsafe_code)]` and denies indexing/unwraps/panics.
2. **Privacy hygiene:** Never commit real `.pcap`, `.pcapng`, `.nchr`, `.nagg`, `.nflw`, `.ninc`, or `.key` files. Committed test fixtures must stay synthetic (`testdata/synth_*.pcap`, `< 500 KiB` total) using RFC 5737 addresses. Run `bash scripts/check_no_real_pcaps.sh` before committing.
3. **Architecture decisions:** Significant tradeoffs or binary format changes must be recorded in [research/DECISIONS.md](research/DECISIONS.md) and matched in [docs/storage-format.md](docs/storage-format.md).
4. **Measured claims only:** Do not report performance or allocation claims without the exact command, build profile, and hardware context in [docs/benchmarks.md](docs/benchmarks.md).

## Running Verification Checks

```bash
# 1. Core formatting, clippy, and unit/integration/property tests (Linux/WSL2 & Windows)
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Frontend typecheck, unit tests, and bundle build (Node 22+)
cd web && npm ci && npm run typecheck && npm test && npm run build && cd ..

# 3. Formal concurrency verification (nc-ring)
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=3 cargo test -p nc-ring --release --test loom_ring

# 4. UB & leak check (nightly Miri — Stacked Borrows and Tree Borrows)
MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check -Zmiri-many-seeds=0..16" \
  cargo +nightly miri test -p nc-ring -p nc-parse
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-symbolic-alignment-check -Zmiri-many-seeds=0..16" \
  cargo +nightly miri test -p nc-ring -p nc-parse

# 5. Repo privacy & fixture size guard
bash scripts/check_no_real_pcaps.sh
```

## License

Dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`). Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion is licensed as `MIT OR Apache-2.0`.

