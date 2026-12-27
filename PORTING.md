# Porting tomlc99 to safe Rust

## Scope and provenance

The canonical public repository is **cktan/tomlc99**; the requested `cktang` owner spelling returns GitHub 404. Upstream has **no tags and no GitHub releases**, so a tagged-release pin is impossible. The port uses exact public commit `62ce93ceb713dc49909d0fef1411f9d37bef83f2`, downloaded on 2026-12-15. See `UPSTREAM.md`.

Upstream now marks tomlc99 obsolete in favor of tomlc17. This project deliberately targets the requested historical `toml.c`/`toml.h` behavior. The unmodified source and MIT licence are in `upstream/`; the same licence is retained at crate-root `LICENSE`.

The core parser, raw-value conversions, table/array access model, timestamp representation, file input, and historical UCS helpers are ported. The sample executables are not separate Rust binaries; `Document::to_toml_test_json` supplies the typed projection needed for recursive differential tests.

## Approach

The implementation follows upstream tokenization and grammar rather than substituting another TOML crate. There are no dependencies.

| C mechanism | Safe Rust representation |
| --- | --- |
| `toml_table_t` pointer lists | `Table` with separate ordered `Vec` collections for values, arrays, and tables |
| `toml_array_t` / `toml_arritem_t` | `Array` and `ArrayItem::{Value, Array, Table}` |
| Raw `char *` values | Byte-backed `RawValue`, converted on demand |
| `toml_datum_t` + manual frees | `Option` results and owned `Vec<u8>`/`Timestamp` values |
| Timestamp nullable pointers | `Option<i32>` fields and optional offset string |
| Current-table pointer | Safe table/array-table path segments |
| `toml_free` and allocation hooks | Ownership, RAII, `String`, and `Vec` |
| `toml_parse` / `toml_parse_file` | `parse`, `parse_bytes`, `parse_reader`, and `parse_file` |
| `toml_rtos/rtoi/rtob/rtod/rtots` | `parse_string`, `parse_int`, `parse_bool`, `parse_float`, `parse_timestamp`, and `RawValue` methods |
| Historical 1–6-byte UTF-8 helpers | Checked `utf8_to_ucs` and `ucs_to_utf8` using byte vectors |

Keys use upstream order—scalar values, arrays, then tables—and NUL-prefix semantics. Byte-backed strings preserve non-UTF-8 data and upstream's extended UCS encodings, avoiding the usual Rust `String` limitation. `to_string`/`text_str`-style UTF-8 conveniences are optional and never lossy.

### Preserved behavior

- Bare and quoted keys, dotted keys, explicit and implicit tables, ten-component selector limit, arrays of tables, and inline-table read-only enforcement.
- Basic/literal and multiline strings, line-ending backslash folding, uppercase-only escape hex digits, and extended UCS output.
- Decimal/binary/octal/hex integers, underscore rules, `strtoll` edge cases, float special values, normalized float spelling, and range errors.
- Optional timestamp components, milliseconds, timezone spelling, and upstream's deliberately weak calendar/clock range validation.
- Array value/array/table/mixed kinds and scalar/mixed type metadata.
- NUL-terminated input and raw/arbitrary byte strings.

## Test coverage

Run everything with `cargo test -j 2` or `make test`. There are **40 Rust tests**, all passing on the reference machine.

### Direct and fixture tests

- `tests/scalar.rs` ports the upstream UCS unit vectors and covers strings, integers, floats, timestamps, raw-value access, and conversion quirks.
- `tests/document.rs` covers the README example, dotted keys, implicit/read-only tables, mixed arrays, arrays of tables, file/reader input, arbitrary bytes, and error lines/messages.
- All **62 bundled `stdex/*.toml` fixtures** are checked against their `.toml.res` success/error expectations. Valid documents also produce recursive typed JSON.

The external toml-test and toml-spec-tests repositories referenced by upstream are not vendored by this commit and were not downloaded. The complete bundled standard corpus, extra upstream examples, C differential corpus, and deterministic generated corpus are used instead.

### C differential tests

`tests/c_oracle.c` builds the pinned `toml.c` and recursively traverses its public API. Hex-framed subprocess I/O avoids unsafe FFI. Successes compare typed JSON containing table/array structure, scalar types, decoded strings, integers, floats, booleans, and timestamps; failures compare error line numbers.

`tests/differential.rs` covers all 62 standard fixtures, four extra/sample documents, and curated scalars, strings, arrays, tables, malformed inputs, embedded NUL, and arbitrary bytes. This found and fixed a real bring-up bug: selector parent lookup incorrectly used the root and duplicated nested tables. The standard nested-table fixtures now prevent regression.

`tests/property.rs` adds **1,852 deterministic generated comparisons**:

- 400 nested generated documents;
- 700 character-mutated documents;
- 500 scalar spellings and extreme exponents;
- 252 arbitrary single-byte literal strings.

The oracle transport writes stdin concurrently with stdout collection, avoiding pipe deadlock on large JSON batches.

`tests/c_audit_oracle.c` adds a full-API hex-framed oracle exposing `toml_parse`, `toml_parse_file`, table/array metadata and counts, `toml_key_exists`, raw value bytes, enhanced `*_in`/`*_at` typed accessors, IEEE-754 `double` bit patterns via `memcpy`, all eight timestamp fields, full error buffer text, direct `toml_rto*` scalar conversions, and `toml_utf8_to_ucs`/`toml_ucs_to_utf8`:

- `tests/audit_gaps.rs` (6 tests) verifies all 62 sorted `stdex/*.toml` fixtures, extra/curated documents, `parse_file`/`parse_reader`, direct scalar conversions, UTF-8/UCS helpers, and single-byte strings and keys against live C output.
- `tests/audit_regressions.rs` (10 tests) pins regressions found by the full-API audit against live C output.
- `tests/audit_differential.rs` (1 test) runs **51,000 fixed-seed differential cases** (structured, mutated, raw, and deep-nested documents, `parse_file`/`parse_reader`, direct scalars including hex floats, `nan(...)` payloads, and leading-zero integers, and UTF-8/UCS helpers), comparing every generated case against live C output. Direct scalar inputs are generated NUL-free because the C `toml_rto*` functions take NUL-terminated C strings.

## Behavior differences and limits

### Core API

No remaining tree, scalar-conversion, or error-line differences are known for defined core-library behavior on practical input sizes. Normal upstream errors and all bundled expected error messages match; internal errors use the documented distinction below.

### Internal error text

C's `e_internal` embeds the upstream C filename and preprocessor line number. Rust returns a stable `line = 0`, `message = "internal error"` instead of exposing those build-specific strings. `duplicate_and_readonly_errors_are_reported_with_lines` pins the Rust behavior with an unclosed array, and the C oracle checks line zero.

### `toml_json.c` utility typo

At the pinned commit, `toml_json.c` tests `toml_rtod_ex` with an inverted condition, so that utility mishandles valid floats. The Rust typed JSON projection and C differential oracle use the core function's actual success convention (`0 == toml_rtod_ex`) and match the intended toml-test representation. This is a bug in the auxiliary utility, not a core parser behavior reproduced by the crate. Float-heavy fixtures and generated scalars cover the chosen behavior.

### Interoperation and C-specific facilities

No raw C ABI or custom allocation hooks are exported. A compatible pointer ABI would require unsafe pointer dereferences and slice/string construction, violating the primary constraint. Rust's owned API and the original C implementation remain independently usable. This is an interoperability/allocator-policy omission, not a TOML behavior difference.

## Unsafe-free proof

The library and every Rust test/example target contain `#![forbid(unsafe_code)]`. There are no normal or development Rust dependencies and no build script. The following audit produces no unsafe blocks:

```sh
grep -RIn --include='*.rs' -E '\bunsafe[[:space:]]*\{' src tests examples
cargo tree --edges normal       # only tomlc99-rs itself
cargo clippy -j 2 --all-targets -- -D warnings
```

`grep` was used instead of adding cargo-geiger and its toolchain/dependency overhead. The C oracle and benchmark are test-only reference programs and are not linked into the Rust library.

## Benchmarks

Command: `make benchmark ITERATIONS=500 SAMPLES=7` (the defaults are the same). C uses `cc -O2 -std=c99`; Rust uses `--release` with thin LTO. Both parse the same 45,096-byte `benches/workload.toml` entirely in memory.

Two operations are measured:

1. Parse plus C `toml_free` / Rust drop.
2. Parse, recursively convert every scalar in the same order, then free/drop. String conversion includes allocation and release/drop; numeric, boolean, float, and timestamp results feed identical checksums on both sides.

Reference environment: Linux x86_64 under gVisor, 2 available CPUs, GCC 16.2.1, rustc 1.100.1, 2026-12-15. Figures are **median wall time per full workload operation from seven samples of 500 iterations**, not a cross-platform guarantee. Checksums match exactly.

| Operation | C | Rust | Relative result |
| --- | ---: | ---: | --- |
| Parse + free/drop | 600.642 µs | 826.454 µs | Rust 1.38× slower |
| Parse + recursive scalar conversion | 876.281 µs | 992.615 µs | Rust 1.13× slower |

C wins both operations on this workload. The Rust implementation prioritizes safe owned data, checked byte access, and idiomatic results. Re-run the target for host-specific numbers; raw output is written to ignored `benches/results.txt`.
