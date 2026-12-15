//! Safe, dependency-free Rust port of tomlc99 at commit `62ce93c`.
//!
//! Values retain their raw TOML representation, like the C API. Scalar
//! conversion is available through [`RawValue`] and the free conversion functions.

#![forbid(unsafe_code)]

mod json;
mod parser;
mod scalar;
mod value;

pub use parser::{Error, parse, parse_bytes, parse_file, parse_reader};
pub use scalar::{
    Timestamp, TimestampKind, parse_bool, parse_float, parse_int, parse_string, parse_timestamp,
    ucs_to_utf8, utf8_to_ucs,
};
pub use value::{Array, ArrayItem, ArrayKind, Document, Node, RawValue, ScalarType, Table};

/// Pinned upstream commit implemented by this crate.
pub const UPSTREAM_COMMIT: &str = "62ce93ceb713dc49909d0fef1411f9d37bef83f2";
