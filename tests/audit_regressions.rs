#![forbid(unsafe_code)]

#[path = "common/audit.rs"]
mod audit;

use audit::{
    compare_parse_outputs, format_scalar_direct_dump, hex, parse_c_scalar_line, run_oracle_lines,
};
use tomlc99_rs::parse_bytes;

#[test]
fn regress_parse_int_length_limit_after_stripping_underscores() {
    let raw_bin = format!("0b{}1", "0_".repeat(50));
    let raw_hex = format!("0x{}f", "0_".repeat(50));
    assert!(raw_bin.len() >= 100);
    assert!(raw_hex.len() >= 100);

    let doc_bin = format!("a = {raw_bin}\n").into_bytes();
    let arr_bin = format!("a = [{raw_bin}]\n").into_bytes();

    let queries = vec![
        format!("S {}", hex(raw_bin.as_bytes())),
        format!("S {}", hex(raw_hex.as_bytes())),
        format!("P {}", hex(&doc_bin)),
        format!("P {}", hex(&arr_bin)),
    ];
    let c_lines = run_oracle_lines(&queries);

    assert_eq!(
        format_scalar_direct_dump(raw_bin.as_bytes()),
        parse_c_scalar_line(&c_lines[0]),
        "parse_int({raw_bin}) mismatch"
    );
    assert_eq!(
        format_scalar_direct_dump(raw_hex.as_bytes()),
        parse_c_scalar_line(&c_lines[1]),
        "parse_int({raw_hex}) mismatch"
    );
    compare_parse_outputs(parse_bytes(&doc_bin), &c_lines[2]).unwrap();
    compare_parse_outputs(parse_bytes(&arr_bin), &c_lines[3]).unwrap();
}

#[test]
fn regress_parse_float_negative_nan_sign_bit() {
    let float6 = std::fs::read("upstream/stdex/float6.toml").unwrap();
    let doc_neg_nan = b"a = -NaN\n";
    let queries = vec![
        format!("S {}", hex(b"-nan")),
        format!("S {}", hex(b"-NaN")),
        format!("P {}", hex(&float6)),
        format!("P {}", hex(doc_neg_nan)),
    ];
    let c_lines = run_oracle_lines(&queries);

    assert_eq!(
        format_scalar_direct_dump(b"-nan"),
        parse_c_scalar_line(&c_lines[0]),
        "parse_float(-nan) sign bit mismatch"
    );
    assert_eq!(
        format_scalar_direct_dump(b"-NaN"),
        parse_c_scalar_line(&c_lines[1]),
        "parse_float(-NaN) sign bit mismatch"
    );
    compare_parse_outputs(parse_bytes(&float6), &c_lines[2]).unwrap();
    compare_parse_outputs(parse_bytes(doc_neg_nan), &c_lines[3]).unwrap();
}

#[test]
fn regress_normalize_key_truncates_at_nul_before_newline_check() {
    let input = b"\"\\u0000\\n\" = 1\n";
    let table_input = b"[a.\"\\u0000\\n\"]\nx = 1\n";
    let queries = vec![
        format!("P {}", hex(input)),
        format!("P {}", hex(table_input)),
    ];
    let c_lines = run_oracle_lines(&queries);
    compare_parse_outputs(parse_bytes(input), &c_lines[0]).unwrap();
    compare_parse_outputs(parse_bytes(table_input), &c_lines[1]).unwrap();
}

#[test]
fn regress_normalize_key_error_messages_match_c() {
    let cases: &[&[u8]] = &[
        b"\"\x01\" = 1\n",
        b"\"\\uD800\" = 1\n",
        b"\"\"\"\\uFFFE\"\"\" = 1\n",
    ];
    let queries: Vec<String> = cases.iter().map(|c| format!("P {}", hex(c))).collect();
    let c_lines = run_oracle_lines(&queries);
    let mut failures = Vec::new();
    for (case, c_line) in cases.iter().zip(&c_lines) {
        if let Err(diff) = compare_parse_outputs(parse_bytes(case), c_line) {
            failures.push(format!("hex={}: {diff}", hex(case)));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

#[test]
fn regress_parse_float_strtod_empty_whitespace_nan_payload_and_hex() {
    let cases: &[&[u8]] = &[
        b"",
        b" ",
        b" 1.5",
        b"\t1",
        b"\x0b1",
        b"\x0c1",
        b"\r1",
        b"\n1",
        b" 0x1p2",
        b"nan(abc)",
        b"-nan(abc)",
        b"nan(1)",
        b"-nan(0x123)",
        b"nan()",
    ];
    let queries: Vec<String> = cases.iter().map(|c| format!("S {}", hex(c))).collect();
    let c_lines = run_oracle_lines(&queries);
    let mut failures = Vec::new();
    for (case, c_line) in cases.iter().zip(&c_lines) {
        let c_dump = parse_c_scalar_line(c_line);
        let r_dump = format_scalar_direct_dump(case);
        let c_d = c_dump.split(',').find(|f| f.starts_with("d=")).unwrap();
        let r_d = r_dump.split(',').find(|f| f.starts_with("d=")).unwrap();
        let c_dx = c_dump.split(',').find(|f| f.starts_with("dx=")).unwrap();
        let r_dx = r_dump.split(',').find(|f| f.starts_with("dx=")).unwrap();
        if r_d != c_d || r_dx != c_dx {
            failures.push(format!(
                "raw={case:?} hex={}: C=({c_d},{c_dx}) Rust=({r_d},{r_dx})",
                hex(case)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

#[test]
fn regress_parse_float_exact_hex_subnormals() {
    let cases: &[&[u8]] = &[
        b" 0x1p-1023",
        b" -0x1p-1023",
        b" 0x1p-1074",
        b" -0x1p-1074",
        b" 0x1ffffffffffffep-1075",
        b" 0x1p-1075",
        b" 0x1.8p-1074",
        b" 0x1fffffffffffffp-1075",
    ];
    let queries: Vec<String> = cases.iter().map(|c| format!("S {}", hex(c))).collect();
    let c_lines = run_oracle_lines(&queries);
    let mut failures = Vec::new();
    for (case, c_line) in cases.iter().zip(&c_lines) {
        let c_dump = parse_c_scalar_line(c_line);
        let r_dump = format_scalar_direct_dump(case);
        let c_d = c_dump.split(',').find(|f| f.starts_with("d=")).unwrap();
        let r_d = r_dump.split(',').find(|f| f.starts_with("d=")).unwrap();
        if r_d != c_d {
            failures.push(format!(
                "raw={case:?} hex={}: C={c_d} Rust={r_d}",
                hex(case)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

#[test]
fn regress_parse_select_closing_bracket_error_lines() {
    let cases: &[&[u8]] = &[
        b"[a.\"\"\"x\\\ny\"\"\"] extra\n",
        b"[[a.\"\"\"x\\\ny\"\"\"]\n",
        b"[a.\"\"\"x\\\ny\"\"\"\n",
    ];
    let queries: Vec<String> = cases.iter().map(|c| format!("P {}", hex(c))).collect();
    let c_lines = run_oracle_lines(&queries);
    let mut failures = Vec::new();
    for (case, c_line) in cases.iter().zip(&c_lines) {
        if let Err(diff) = compare_parse_outputs(parse_bytes(case), c_line) {
            failures.push(format!("hex={}: {diff}", hex(case)));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

#[test]
fn regress_parse_int_strtoll_whitespace_and_base0() {
    let cases: &[&[u8]] = &[
        b" 1", b"\t1", b"\x0b1", b"\x0c1", b"\r1", b"\n1", b" 010", b" 0x10", b"0x 1", b" ",
        b"+ 1", b"0b 1", b"0o 7",
    ];
    let queries: Vec<String> = cases.iter().map(|c| format!("S {}", hex(c))).collect();
    let c_lines = run_oracle_lines(&queries);
    let mut failures = Vec::new();
    for (case, c_line) in cases.iter().zip(&c_lines) {
        let c_dump = parse_c_scalar_line(c_line);
        let r_dump = format_scalar_direct_dump(case);
        // Only assert integer field parity in this regression test.
        let c_i = c_dump.split(',').find(|f| f.starts_with("i=")).unwrap();
        let r_i = r_dump.split(',').find(|f| f.starts_with("i=")).unwrap();
        if r_i != c_i {
            failures.push(format!(
                "raw={case:?} hex={}: C={c_i} Rust={r_i}",
                hex(case)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

#[test]
fn regress_parse_float_hex_huge_exponent_no_overflow() {
    let cases: &[&[u8]] = &[
        b" 0x10p99999999999999999999",
        b" 0x0.1p-99999999999999999999",
        b" -0x10p+99999999999999999999",
        b" -0x0.1p-99999999999999999999",
        b" 0x10p-99999999999999999999",
        b" 0x0.1p99999999999999999999",
    ];
    let queries: Vec<String> = cases.iter().map(|c| format!("S {}", hex(c))).collect();
    let c_lines = run_oracle_lines(&queries);
    let mut failures = Vec::new();
    for (case, c_line) in cases.iter().zip(&c_lines) {
        let c_dump = parse_c_scalar_line(c_line);
        let r_dump = format_scalar_direct_dump(case);
        if r_dump != c_dump {
            failures.push(format!(
                "raw={case:?} hex={}: C={c_dump} Rust={r_dump}",
                hex(case)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
    assert!(
        tomlc99_rs::RawValue::new(b" 0x10p99999999999999999999".to_vec())
            .to_float()
            .is_none()
    );
    assert!(
        tomlc99_rs::RawValue::new(b" 0x0.1p-99999999999999999999".to_vec())
            .to_float()
            .is_none()
    );
}
