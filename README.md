# tomlc99-rs

A safe, dependency-free Rust port of [cktan/tomlc99](https://github.com/cktan/tomlc99), pinned to commit `62ce93ceb713dc49909d0fef1411f9d37bef83f2`. The MIT licence is retained verbatim at crate-root `LICENSE` and `upstream/LICENSE`.

Upstream has no tags or releases and now marks tomlc99 obsolete in favor of tomlc17. This crate intentionally implements the requested historical tomlc99 behavior at the pinned commit.

## Rust API

```rust
use tomlc99_rs::{Document, Node};

let document = Document::parse(r#"
[server]
host = "www.example.com"
port = [8080, 8181, 8282]
"#)?;

let Some(Node::Table(server)) = document.get("server") else { panic!() };
let Some(Node::Value(host)) = server.get("host") else { panic!() };
assert_eq!(host.to_string().as_deref(), Some("www.example.com"));

let Some(Node::Array(ports)) = server.get("port") else { panic!() };
assert_eq!(ports.len(), 3);

# Ok::<(), tomlc99_rs::Error>(())
```

`Document::parse_file` and `parse_reader` cover file/stream input. `Document::parse_bytes` preserves arbitrary bytes and stops at the first NUL like C. Tables retain upstream key ordering and implicit/read-only metadata; arrays retain element kind and scalar type metadata. Raw values provide checked string, boolean, integer, float, and timestamp conversions.

`Document::to_toml_test_json` produces the recursive typed JSON representation used by the differential oracle. Strings are byte-backed, so historical extended UTF-8 and non-UTF-8 data are not lost; UTF-8 convenience accessors return `None` when text is not valid UTF-8.

## Build and test

```sh
cargo test -j 2                 # unit, fixture, C differential, and generated tests
cargo clippy -j 2 --all-targets -- -D warnings
make test                       # explicitly builds the C oracle first
make benchmark                  # fair optimized C/Rust parse and conversion benchmarks
```

The library has no dependencies, build script, C linkage, or unsafe code. Tests compile the pinned C source into a hex-framed subprocess oracle. Every Rust target uses `#![forbid(unsafe_code)]`.

A pointer-based C ABI is intentionally not exported because it would require unsafe pointer operations. The original C implementation remains in `upstream/` for testing and benchmarks.

See [PORTING.md](PORTING.md) for provenance, architecture, behavior notes, test coverage, unsafe-free proof, and measured performance.

## How this port was made

An AI coding agent running an open-weight model wrote this port, and a separate AI review checked it: unsafe-free on
every target, differential tests against the unmodified C original (vendored in `upstream/`), clippy clean, and
benchmarks re-run. See `PORTING.md` for the behaviour differences. Issues and corrections are welcome.
