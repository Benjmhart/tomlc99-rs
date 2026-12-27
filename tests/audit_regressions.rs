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
