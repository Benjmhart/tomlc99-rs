#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::fmt::Write as _;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use tomlc99_rs::{
    Array, ArrayItem, ArrayKind, Document, Node, RawValue, Table, Timestamp, parse_bool,
    parse_float, parse_int, parse_string, parse_timestamp, ucs_to_utf8, utf8_to_ucs,
};

pub const MISSING_KEY_SENTINEL: &str = "__audit_missing_key_sentinel__";
pub const DEFAULT_BATCH_SIZE: usize = 512;

pub fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".into();
    }
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 15) as usize] as char);
    }
    output
}

pub fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert_eq!(s.len() % 2, 0, "odd hex length: {s}");
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i]);
        let lo = hex_nibble(bytes[i + 1]);
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte {b:#x}"),
    }
}

fn hex_opt_bytes(value: Option<&[u8]>) -> String {
    match value {
        Some(bytes) => hex(bytes),
        None => "none".into(),
    }
}

fn hex_opt_i32(value: Option<i32>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => "none".into(),
    }
}

pub fn audit_oracle() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let target_dir = root.join("target");
        std::fs::create_dir_all(&target_dir).expect("create target dir");
        let final_path = target_dir.join("c-audit-oracle");
        let tmp_path = target_dir.join(format!("c-audit-oracle.tmp.{}", std::process::id()));
        let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
        let status = Command::new(&cc)
            .args([
                "-O2",
                "-std=c99",
                "-Wall",
                "-Wextra",
                "-pedantic",
                "-Iupstream",
                "tests/c_audit_oracle.c",
                "upstream/toml.c",
                "-o",
            ])
            .arg(&tmp_path)
            .arg("-lm")
            .current_dir(&root)
            .status()
            .expect("invoke C compiler for audit oracle");
        assert!(status.success(), "failed to compile tests/c_audit_oracle.c");
        std::fs::rename(&tmp_path, &final_path).expect("atomically install c-audit-oracle");
        final_path
    })
}

pub fn run_oracle_lines(queries: &[String]) -> Vec<String> {
    if queries.is_empty() {
        return Vec::new();
    }
    let bin = audit_oracle();
    let mut results = Vec::with_capacity(queries.len());
    for chunk in queries.chunks(DEFAULT_BATCH_SIZE) {
        let mut payload = Vec::new();
        for q in chunk {
            payload.extend_from_slice(q.as_bytes());
            payload.push(b'\n');
        }
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn c-audit-oracle");
        let mut stdin = child.stdin.take().expect("oracle stdin");
        let writer = std::thread::spawn(move || stdin.write_all(&payload));
        let output = child.wait_with_output().expect("wait for c-audit-oracle");
        writer
            .join()
            .expect("oracle stdin writer thread panicked")
            .expect("write to c-audit-oracle stdin");
        assert!(
            output.status.success(),
            "c-audit-oracle failed: status={:?} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("c-audit-oracle stdout utf-8");
        let lines: Vec<String> = stdout.lines().map(str::to_owned).collect();
        assert_eq!(
            lines.len(),
            chunk.len(),
            "c-audit-oracle returned {} lines for {} queries",
            lines.len(),
            chunk.len()
        );
        results.extend(lines);
    }
    results
}

pub fn format_timestamp_dump(ts: &Timestamp) -> String {
    format!(
        "TS(y={},m={},d={},H={},M={},S={},ms={},z={})",
        hex_opt_i32(ts.year),
        hex_opt_i32(ts.month),
        hex_opt_i32(ts.day),
        hex_opt_i32(ts.hour),
        hex_opt_i32(ts.minute),
        hex_opt_i32(ts.second),
        hex_opt_i32(ts.millisecond),
        hex_opt_bytes(ts.offset.as_deref().map(str::as_bytes)),
    )
}

pub fn format_raw_dump(raw: &RawValue) -> String {
    let mut out = String::new();
    let _ = write!(out, "V(raw={}", hex(raw.raw()));
    let _ = write!(
        out,
        ",s={}",
        hex_opt_bytes(raw.to_string_bytes().as_deref())
    );
    let _ = write!(
        out,
        ",b={}",
        raw.to_bool()
            .map_or_else(|| "none".into(), |v| if v { "1" } else { "0" }.into())
    );
    let _ = write!(
        out,
        ",i={}",
        raw.to_int()
            .map_or_else(|| "none".into(), |v| v.to_string())
    );
    let _ = write!(
        out,
        ",d={}",
        raw.to_float()
            .map_or_else(|| "none".into(), |v| format!("{:016x}", v.to_bits()))
    );
    let _ = write!(
        out,
        ",dx={}",
        raw.to_float().map_or_else(
            || "none".into(),
            |v| {
                let norm = normalize_float_spelling(raw.raw()).unwrap_or_default();
                format!("{:016x}:{}", v.to_bits(), hex(&norm))
            }
        )
    );
    let _ = write!(
        out,
        ",ts={})",
        raw.to_timestamp()
            .as_ref()
            .map_or_else(|| "none".into(), format_timestamp_dump)
    );
    out
}

fn normalize_float_spelling(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    for &b in raw {
        if b != b'_' {
            out.push(b);
        }
    }
    Some(out)
}

pub fn format_scalar_direct_dump(raw: &[u8]) -> String {
    let mut out = String::new();
    let _ = write!(out, "raw={}", hex(raw));
    let _ = write!(out, ",s={}", hex_opt_bytes(parse_string(raw).as_deref()));
    let _ = write!(
        out,
        ",b={}",
        parse_bool(raw).map_or_else(|| "none".into(), |v| if v { "1" } else { "0" }.into())
    );
    let _ = write!(
        out,
        ",i={}",
        parse_int(raw).map_or_else(|| "none".into(), |v| v.to_string())
    );
    let _ = write!(
        out,
        ",d={}",
        parse_float(raw).map_or_else(|| "none".into(), |v| format!("{:016x}", v.to_bits()))
    );
    let _ = write!(
        out,
        ",dx={}",
        parse_float(raw).map_or_else(
            || "none".into(),
            |v| {
                let norm = normalize_float_spelling(raw).unwrap_or_default();
                format!("{:016x}:{}", v.to_bits(), hex(&norm))
            }
        )
    );
    let _ = write!(
        out,
        ",ts={}",
        parse_timestamp(raw)
            .as_ref()
            .map_or_else(|| "none".into(), format_timestamp_dump)
    );
    out
}

pub fn format_table_dump(table: &Table) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "T(key={},nk={},na={},nt={},em={},entries=[",
        hex_opt_bytes(table.key()),
        table.value_count(),
        table.array_count(),
        table.table_count(),
        i32::from(table.contains_key(MISSING_KEY_SENTINEL))
    );
    for (i, key) in table.keys().enumerate() {
        if i > 0 {
            out.push(';');
        }
        let exists = i32::from(table.contains_key_bytes(key));
        let _ = write!(out, "K(k={},ex={},", hex(key), exists);
        match table.get_bytes(key).expect("table key resolves") {
            Node::Value(v) => {
                out.push_str("v=");
                out.push_str(&format_raw_dump(v));
            }
            Node::Array(a) => {
                out.push_str("a=");
                out.push_str(&format_array_dump(a));
            }
            Node::Table(t) => {
                out.push_str("t=");
                out.push_str(&format_table_dump(t));
            }
        }
        out.push(')');
    }
    out.push_str("])");
    out
}

pub fn format_array_dump(array: &Array) -> String {
    let kind_code: u8 = match array.kind() {
        ArrayKind::Unknown => 0,
        ArrayKind::Values => b'v',
        ArrayKind::Arrays => b'a',
        ArrayKind::Tables => b't',
        ArrayKind::Mixed => b'm',
    };
    let type_code: u8 = array.scalar_type().map_or(0, |t| t.code() as u8);
    let mut out = String::new();
    let _ = write!(
        out,
        "A(key={},kind={},type={},n={},items=[",
        hex_opt_bytes(array.key()),
        kind_code,
        type_code,
        array.len()
    );
    for (i, item) in array.items().iter().enumerate() {
        if i > 0 {
            out.push(';');
        }
        match item {
            ArrayItem::Value(v) => out.push_str(&format_raw_dump(v)),
            ArrayItem::Array(a) => out.push_str(&format_array_dump(a)),
            ArrayItem::Table(t) => out.push_str(&format_table_dump(t)),
        }
    }
    out.push_str("])");
    out
}

pub fn format_document_dump(doc: &Document) -> String {
    format_table_dump(doc.root())
}

pub fn format_rust_parse_result(res: Result<Document, tomlc99_rs::Error>) -> (bool, String) {
    match res {
        Ok(doc) => (true, format_document_dump(&doc)),
        Err(err) => (false, format!("{} {}", err.line, err)),
    }
}

pub fn parse_c_result(line: &str) -> Result<String, (usize, String)> {
    if let Some(rest) = line.strip_prefix("O ") {
        let bytes = unhex(rest);
        Ok(String::from_utf8(bytes).expect("oracle dump is ASCII hex"))
    } else if let Some(rest) = line.strip_prefix("E ") {
        let (line_s, msg_hex) = rest.split_once(' ').expect("error line format");
        let line_no: usize = line_s.parse().expect("error line number");
        let msg = String::from_utf8_lossy(&unhex(msg_hex)).into_owned();
        Err((line_no, msg))
    } else {
        panic!("unexpected oracle output line: {line}");
    }
}

pub fn parse_c_scalar_line(line: &str) -> String {
    let rest = line
        .strip_prefix("S ")
        .unwrap_or_else(|| panic!("unexpected scalar oracle line: {line}"));
    String::from_utf8(unhex(rest)).expect("scalar oracle dump is ASCII hex")
}

pub fn format_rust_utf8_to_ucs(input: &[u8]) -> String {
    match utf8_to_ucs(input) {
        Some((code, consumed)) => format!("OK {consumed} {code}"),
        None => "ERR".into(),
    }
}

pub fn format_rust_ucs_to_utf8(code: i64) -> String {
    match ucs_to_utf8(code) {
        Some(bytes) => format!("OK {}", hex(&bytes)),
        None => "ERR".into(),
    }
}

/// Compare a Rust parse result against a parsed C oracle result.
/// Returns `Ok(())` on match or `Err(description)` on divergence.
pub fn compare_parse_outputs(
    rust_res: Result<Document, tomlc99_rs::Error>,
    c_line: &str,
) -> Result<(), String> {
    let c_res = parse_c_result(c_line);
    match (rust_res, c_res) {
        (Ok(doc), Ok(c_dump)) => {
            let r_dump = format_document_dump(&doc);
            if r_dump == c_dump {
                Ok(())
            } else {
                Err(format!("tree mismatch\n  C:    {c_dump}\n  Rust: {r_dump}"))
            }
        }
        (Err(r_err), Err((c_line_no, c_msg))) => {
            if c_msg.starts_with("internal error (") {
                if r_err.line == 0 && r_err.message == "internal error" {
                    Ok(())
                } else {
                    Err(format!(
                        "internal error mismatch\n  C:    line={c_line_no} msg={c_msg:?}\n  Rust: line={} msg={:?}",
                        r_err.line, r_err.message
                    ))
                }
            } else {
                let r_full = r_err.to_string();
                if r_err.line == c_line_no && r_full == c_msg {
                    Ok(())
                } else {
                    Err(format!(
                        "error mismatch\n  C:    line={c_line_no} msg={c_msg:?}\n  Rust: line={} msg={r_full:?}",
                        r_err.line
                    ))
                }
            }
        }
        (Ok(doc), Err((c_line_no, c_msg))) => Err(format!(
            "Rust accepted, C rejected\n  C:    line={c_line_no} msg={c_msg:?}\n  Rust: {}",
            format_document_dump(&doc)
        )),
        (Err(r_err), Ok(c_dump)) => Err(format!(
            "Rust rejected, C accepted\n  C:    {c_dump}\n  Rust: line={} msg={:?}",
            r_err.line, r_err.message
        )),
    }
}
