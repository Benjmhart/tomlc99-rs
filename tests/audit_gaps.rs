#![forbid(unsafe_code)]

#[path = "common/audit.rs"]
mod audit;

use audit::{
    compare_parse_outputs, format_rust_ucs_to_utf8, format_rust_utf8_to_ucs,
    format_scalar_direct_dump, hex, parse_c_scalar_line, run_oracle_lines,
};
use std::path::PathBuf;
use tomlc99_rs::{parse_bytes, parse_file, parse_reader};

fn collect_stdex_paths() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir("upstream/stdex")
        .expect("read upstream/stdex")
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().and_then(|v| v.to_str()) == Some("toml"))
        .collect();
    paths.sort();
    paths
}

#[test]
fn audit_all_62_stdex_full_api_and_errors_match_c() {
    let paths = collect_stdex_paths();
    assert_eq!(paths.len(), 62, "expected 62 stdex fixtures");
    let inputs: Vec<Vec<u8>> = paths
        .iter()
        .map(|path| std::fs::read(path).expect("read fixture"))
        .collect();
    let queries: Vec<String> = inputs.iter().map(|b| format!("P {}", hex(b))).collect();
    let c_lines = run_oracle_lines(&queries);

    let mut failures = Vec::new();
    for ((path, input), c_line) in paths.iter().zip(&inputs).zip(&c_lines) {
        if let Err(diff) = compare_parse_outputs(parse_bytes(input), c_line) {
            failures.push(format!("{}: {diff}", path.display()));
        }
    }
    assert!(
        failures.is_empty(),
        "stdex divergences ({}):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );
}

#[test]
fn audit_extra_and_curated_full_api_match_c() {
    let mut inputs: Vec<(String, Vec<u8>)> = Vec::new();
    for path in [
        "upstream/sample.toml",
        "upstream/test1/extra/array_of_tables.toml",
        "upstream/test1/extra/inline_array.toml",
        "upstream/test1/extra/inline_table.toml",
    ] {
        inputs.push((path.to_owned(), std::fs::read(path).expect("read extra")));
    }

    let curated: &[&[u8]] = &[
        b"",
        b"# comment\n",
        b"a = 1\n",
        b"a=0xdeadBEEF\n",
        b"a=0o755\n",
        b"a=0b1010\n",
        b"a = 1_000_000\n",
        b"a = 01\n",
        b"a = 9223372036854775807\n",
        b"a = -9223372036854775808\n",
        b"a = 9223372036854775808\n",
        b"a = +1.5\n",
        b"a = -0.0\n",
        b"a = 1e2\n",
        b"a = 0e6\n",
        b"a = 0e-999\n",
        b"a = -0e999\n",
        b"a = 0.0e5\n",
        b"a = inf\n",
        b"a = +inf\n",
        b"a = -inf\n",
        b"a = nan\n",
        b"a = -NaN\n",
        b"a = 1e999\n",
        b"a = 1e-999\n",
        b"a = 2.2250738585072014e-308\n",
        b"a = 2.2250738585072012e-308\n",
        b"a = 2.2250738585072011e-308\n",
        b"a = 2.2250738585072009e-308\n",
        b"a = true\n",
        b"a = false\n",
        b"a = 'literal\\n'\n",
        b"a = \"hello\\nworld\"\n",
        b"a = \"\\u20AC\"\n",
        b"a = \"\\uabcd\"\n",
        b"a = \"\\uD800\"\n",
        b"a = \"unterminated\n",
        b"a = '''\nmultiline\n'''\n",
        b"a = \"\"\"\nhello\\nworld\"\"\"\n",
        b"a = 1979-05-27\n",
        b"a = 07:32:00\n",
        b"a = 07:32:00.123456\n",
        b"a = 07:32:00Z\n",
        b"a = 07:32:00+05:30\n",
        b"a = 1979-05-27T07:32:00.123Z\n",
        b"a = 1979-05-27 07:32:00+05:30\n",
        b"a = 1979-05-27T99:99:99Z\n",
        b"a = []\n",
        b"a = [1,2,3,]\n",
        b"a = [1,\"mixed\",[2],{x=3}]\n",
        b"a = [1, 1.0]\n",
        b"a = [[1, 2], [3]]\n",
        b"a = [{x=1}, {y=2}]\n",
        b"a = { x = 1, y = { z = 2 } }\n",
        b"a = { x = 1, }\n",
        b"a = {x=1\n}\n",
        b"physical.color = \"orange\"\nphysical.shape = \"round\"\n",
        b"[a.b.c]\nx=1\n[a.b]\ny=2\n",
        b"[a]\nx=1\n[a]\n",
        b"a=1\na=2\n",
        b"a = { b = 1 }\na.c = 2\n",
        b"[[products]]\nname=\"Hammer\"\n[[products]]\nname=\"Nail\"\n[products.details]\ncolor=\"gray\"\n",
        b"fruits=[]\n[[fruits]]\n",
        b"[fruit.physical]\ncolor=\"red\"\n[[fruit]]\nname=\"apple\"\n",
        b"a = [1]\n[a.j]\n",
        b"a = [[1]]\n[a.j]\n",
        b"a = [[{x=1}]]\n[a.j]\ny=0\n",
        b"a = \xff\n",
        b"a = '\xff'\n",
        b"a = '\x01'\n",
        b"a = \"\x01\"\n",
        b"a=1\0a=2\n",
        b"a = [1\n",
        b"a = {x=1\n",
        b"[a.b.c\nx=1\n",
        b"a = -\n",
        b"a = +\n",
        b"a = 0x\n",
        b"a = 0o\n",
        b"a = 0b\n",
        b"a = 0x0x1\n",
        b"a = 0x-0x1\n",
        b"a = 0x0x\n",
        b"\"\\u0000\\n\" = 1\n",
        b"\"\x01\" = 1\n",
        b"\"\\uD800\" = 1\n",
        b"[a.\"\"\"x\\\ny\"\"\"] extra\n",
        b"[[a.\"\"\"x\\\ny\"\"\"]\n",
    ];
    for (i, case) in curated.iter().enumerate() {
        inputs.push((format!("curated[{i}]"), case.to_vec()));
    }
    let long_bin = format!("a = 0b{}1\n", "0_".repeat(50));
    inputs.push(("long_bin".into(), long_bin.into_bytes()));
    let long_bin_arr = format!("a = [0b{}1]\n", "0_".repeat(50));
    inputs.push(("long_bin_arr".into(), long_bin_arr.into_bytes()));
    let long_float = format!("a = 1_{}_0\n", "9".repeat(96));
    inputs.push(("long_float".into(), long_float.into_bytes()));

    let queries: Vec<String> = inputs
        .iter()
        .map(|(_, b)| format!("P {}", hex(b)))
        .collect();
    let c_lines = run_oracle_lines(&queries);

    let mut failures = Vec::new();
    for ((label, input), c_line) in inputs.iter().zip(&c_lines) {
        if let Err(diff) = compare_parse_outputs(parse_bytes(input), c_line) {
            failures.push(format!("{label} (hex={}): {diff}", hex(input)));
        }
    }
    assert!(
        failures.is_empty(),
        "extra/curated divergences ({}):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );
}

#[test]
fn audit_parse_file_and_reader_match_c_toml_parse_file() {
    let mut cases: Vec<(String, Vec<u8>)> = vec![
        (
            "sample.toml".into(),
            std::fs::read("upstream/sample.toml").expect("read sample"),
        ),
        ("empty".into(), Vec::new()),
        ("simple".into(), b"[s]\nk = \"v\"\nn = 42\n".to_vec()),
        ("embedded_nul".into(), b"a = 1\0invalid{{{\n".to_vec()),
        ("syntax_err".into(), b"a = [1, 2\n".to_vec()),
    ];
    for path in collect_stdex_paths().into_iter().take(10) {
        let name = path.display().to_string();
        cases.push((name, std::fs::read(path).expect("read stdex")));
    }
    // Larger than C's 1000-byte fread chunk size in toml_parse_file.
    let mut large = String::new();
    for i in 0..120 {
        large.push_str(&format!("key_{i:03} = \"value_{i:03}_padding_text\"\n"));
    }
    assert!(large.len() > 2500);
    cases.push(("large_gt_1000".into(), large.into_bytes()));

    let queries: Vec<String> = cases.iter().map(|(_, b)| format!("F {}", hex(b))).collect();
    let c_lines = run_oracle_lines(&queries);

    let tmp_dir = std::env::temp_dir();
    let mut failures = Vec::new();
    for (idx, ((label, input), c_line)) in cases.iter().zip(&c_lines).enumerate() {
        let file_path = tmp_dir.join(format!(
            "tomlc99_rs_audit_{}_{idx}.toml",
            std::process::id()
        ));
        std::fs::write(&file_path, input).expect("write temp file");
        let file_res = parse_file(&file_path);
        let _ = std::fs::remove_file(&file_path);
        let reader_res = parse_reader(std::io::Cursor::new(input));

        if let Err(diff) = compare_parse_outputs(file_res, c_line) {
            failures.push(format!("parse_file {label}: {diff}"));
        }
        if let Err(diff) = compare_parse_outputs(reader_res, c_line) {
            failures.push(format!("parse_reader {label}: {diff}"));
        }
    }
    assert!(
        failures.is_empty(),
        "file/reader divergences ({}):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );
}

#[test]
fn audit_direct_scalar_conversions_match_c() {
    let mut cases: Vec<Vec<u8>> = [
        &b""[..],
        b" ",
        b"\t1",
        b" 010",
        b" 0x10",
        b" 1.5",
        b"\x0b1",
        b"\x0c1",
        b"\r1",
        b"\n1",
        b"true",
        b"false",
        b"True",
        b"0",
        b"-0",
        b"+0",
        b"+42",
        b"-42",
        b"1_000_000",
        b"01",
        b"00",
        b"_1",
        b"1_",
        b"1__0",
        b"+",
        b"-",
        b"--0",
        b"+-0",
        b"1+2",
        b"0x",
        b"0o",
        b"0b",
        b"-0x",
        b"0x_dead",
        b"0xdeadBEEF",
        b"0x+1",
        b"0x-1",
        b"0x0x1",
        b"0x-0x1",
        b"0x+0x1",
        b"0x0X1",
        b"0x0x",
        b"0o755",
        b"0o+7",
        b"0b1010_0101",
        b"0b+1",
        b"0y10",
        b"9223372036854775807",
        b"-9223372036854775808",
        b"9223372036854775808",
        b"-9223372036854775809",
        b"0.0",
        b"-0.0",
        b"+0.0",
        b"+1.5",
        b"1_000.000_1",
        b"1e2",
        b"-2E-2",
        b"0e6",
        b"0e-999",
        b"-0e999",
        b"0.0e5",
        b"0.0e-999",
        b"01.0",
        b".5",
        b"1.",
        b"1__0.0",
        b"1e999",
        b"1e-999",
        b"1e-320",
        b"2.2250738585072014e-308",
        b"2.2250738585072012e-308",
        b"2.2250738585072011e-308",
        b"2.2250738585072009e-308",
        b"1.7976931348623157e+308",
        b"1.7976931348623159e+308",
        b"0x1p2",
        b"inf",
        b"+inf",
        b"-inf",
        b"+INFINITY",
        b"-infinity",
        b"nan",
        b"+nan",
        b"-nan",
        b"-NaN",
        b"nan(abc)",
        b"\"hello\"",
        b"'literal\\n'",
        b"\"\\b\\t\\n\\f\\r\\\"\\\\\\u0041\\u20AC\"",
        b"\"\\U001FFFFF\"",
        b"\"\\U00000041\"",
        b"\"\\uabcd\"",
        b"\"\\q\"",
        b"\"\\uD800\"",
        b"\"\x01\"",
        b"'\x01'",
        b"\"\"\"\nhello\nworld\"\"\"",
        b"'''\r\nhello\r\nworld'''",
        b"\"\"\"a\\ \n  b\"\"\"",
        b"\"\"\"a\\\n  b\"\"\"",
        b"\"unterminated",
        b"'",
        b"\"",
        b"\"\"",
        b"''",
        b"\"\"\"\"\"",
        b"'''''",
        b"\"\"\"\"\"\"",
        b"''''''",
        b"1979-05-27T07:32:00.999Z",
        b"1979-05-27T07:32:00.999z",
        b"1979-05-27",
        b"07:32:00",
        b"07:32:00.",
        b"07:32:00.123456",
        b"07:32:00Z",
        b"07:32:00+05:30",
        b"1979-05-27 07:32:00+05",
        b"1979-05-27 07:32:00+0530",
        b"1979-05-27t07:32:00-07:30",
        b"9999-99-99T99:99:99Z",
        b"1979-05-27T",
        b"1979-05-27X07:32:00",
        b"07:32:00.1",
        b"07:32:00.01",
        b"07:32:00.001",
        b"07:32:00.999999999",
        b"07:32:00-00",
        b"07:32:00+00:00",
        b"1979-05-27T07:32:00+0",
        b"1979-05-27T07:32:00+00:",
        b"1979-05-27T07:32:00-",
        b"1979-05-27T07:32:00Z+05:30",
        b" 0x1.fffffffffffffp+1023",
        b" 0x1.fffffffffffffp+1024",
        b" 0x1.0000000000001p-1022",
        b" 0x1p-1022",
        b" 0x1p-1023",
        b" 0x0.fffffffffffffp-1022",
        b" 0x1p0",
        b" 0x.8p1",
        b" 0x1.p0",
        b" -0x0p0",
        b" +0x0p-9999",
        b" 0x1p+99999999999999999999",
        b" 0x1.00000000000008p0",
        b" 0x1.00000000000018p0",
        b" 0x000000000000000000000000001p0",
        b" 0x12345678901234567890p-10",
        b" 0x1.8p+10",
        b" 0x1.8p-10",
        b" 0x1.8a3d70a3d70a4p-5",
        b"nan(0x1234567890abcdef)",
        b"nan(0x8000000000000000)",
        b"nan(99999999999999999999999999999)",
        b"nan(08)",
        b"nan(077)",
        b"nan(0x)",
        b"nan(12a)",
        b"nan(0X1)",
        b"nan(010)",
        b"nan(18446744073709551615)",
        b"nan(18446744073709551616)",
        b"2.2250738585072013e-308",
        b" 0x0x1",
        b"0x 0x1",
        b" -010",
        b" +010",
        b" 078",
        b" 0000000000000000000000000000000001",
        b" 0x",
        b"0x ",
        b"0x\t",
        b"0x0x0",
        b"9999999999999999999999999999999999999999",
        b"0x7fffffffffffffff",
        b"-0x8000000000000000",
        b"-0x8000000000000001",
        b"0x8000000000000000",
        b"\"\"\"a\\   \n  b\"\"\"",
        b"\"\"\"\rx\"\"\"",
        b"\"\\u0000\"",
        b"\"\\u0000a\"",
    ]
    .iter()
    .map(|c| c.to_vec())
    .collect();

    cases.push(format!("0b{}1", "0_".repeat(50)).into_bytes());
    cases.push(format!("0x{}f", "0_".repeat(50)).into_bytes());
    cases.push(format!("1_{}_0", "9".repeat(96)).into_bytes());
    cases.push(format!("1_{}_0", "9".repeat(99)).into_bytes());

    let queries: Vec<String> = cases.iter().map(|b| format!("S {}", hex(b))).collect();
    let c_lines = run_oracle_lines(&queries);

    let mut failures = Vec::new();
    for (input, c_line) in cases.iter().zip(&c_lines) {
        let c_dump = parse_c_scalar_line(c_line);
        let r_dump = format_scalar_direct_dump(input);
        if r_dump != c_dump {
            failures.push(format!(
                "raw={:?} (hex={})\n  C:    {c_dump}\n  Rust: {r_dump}",
                String::from_utf8_lossy(input),
                hex(input)
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "direct scalar divergences ({}):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );
}

#[test]
fn audit_utf8_ucs_helpers_match_c() {
    let mut queries = Vec::new();
    let mut u_inputs: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x00],
        vec![0x7f],
        vec![0x80],
        vec![0xc0, 0x80],
        vec![0xc2, 0x80],
        vec![0xdf, 0xbf],
        vec![0xe0, 0x80],
        vec![0xe0, 0xa0, 0x80],
        vec![0xef, 0xbf, 0xbd],
        vec![0xf0, 0x90, 0x80, 0x80],
        vec![0xf7, 0xbf, 0xbf, 0xbf],
        vec![0xf8, 0x88, 0x80, 0x80, 0x80],
        vec![0xfb, 0xbf, 0xbf, 0xbf, 0xbf],
        vec![0xfc, 0x84, 0x80, 0x80, 0x80, 0x80],
        vec![0xfd, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf],
        vec![0xfe],
        vec![0xff],
    ];
    for b in 0u8..=255 {
        u_inputs.push(vec![b]);
    }
    let c_codes: Vec<i64> = vec![
        i64::MIN,
        -100,
        -1,
        0,
        1,
        0x7f,
        0x80,
        0x7ff,
        0x800,
        0xd7ff,
        0xd800,
        0xdfff,
        0xe000,
        0xfffd,
        0xfffe,
        0xffff,
        0x10000,
        0x10ffff,
        0x110000,
        0x1fffff,
        0x200000,
        0x3ffffff,
        0x4000000,
        0x7fffffff,
        0x80000000,
        i64::MAX,
    ];

    for b in &u_inputs {
        queries.push(format!("U {}", hex(b)));
    }
    for code in &c_codes {
        queries.push(format!("C {code}"));
    }
    let c_lines = run_oracle_lines(&queries);
    let (u_lines, c_code_lines) = c_lines.split_at(u_inputs.len());

    let mut failures = Vec::new();
    for (input, c_line) in u_inputs.iter().zip(u_lines) {
        let r_line = format_rust_utf8_to_ucs(input);
        if r_line != *c_line {
            failures.push(format!(
                "utf8_to_ucs({}): C={c_line} Rust={r_line}",
                hex(input)
            ));
        }
    }
    for (code, c_line) in c_codes.iter().zip(c_code_lines) {
        let r_line = format_rust_ucs_to_utf8(*code);
        if r_line != *c_line {
            failures.push(format!("ucs_to_utf8({code:#x}): C={c_line} Rust={r_line}"));
        }
    }
    assert!(
        failures.is_empty(),
        "utf8/ucs divergences ({}):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );
}

#[test]
fn audit_single_byte_strings_and_keys_match_c() {
    let mut inputs: Vec<(String, Vec<u8>)> = Vec::new();
    for b in 1u8..=255 {
        inputs.push((
            format!("lit_val_{b:#04x}"),
            vec![b'a', b'=', b'\'', b, b'\'', b'\n'],
        ));
        inputs.push((
            format!("bas_val_{b:#04x}"),
            vec![b'a', b'=', b'"', b, b'"', b'\n'],
        ));
        inputs.push((
            format!("mlit_val_{b:#04x}"),
            vec![
                b'a', b'=', b'\'', b'\'', b'\'', b, b'\'', b'\'', b'\'', b'\n',
            ],
        ));
        inputs.push((
            format!("mbas_val_{b:#04x}"),
            vec![b'a', b'=', b'"', b'"', b'"', b, b'"', b'"', b'"', b'\n'],
        ));
        inputs.push((
            format!("skey_{b:#04x}"),
            vec![b'\'', b, b'\'', b'=', b'1', b'\n'],
        ));
        inputs.push((
            format!("dkey_{b:#04x}"),
            vec![b'"', b, b'"', b'=', b'1', b'\n'],
        ));
    }
    let queries: Vec<String> = inputs
        .iter()
        .map(|(_, b)| format!("P {}", hex(b)))
        .collect();
    let c_lines = run_oracle_lines(&queries);

    let mut failures = Vec::new();
    for ((label, input), c_line) in inputs.iter().zip(&c_lines) {
        if let Err(diff) = compare_parse_outputs(parse_bytes(input), c_line) {
            failures.push(format!("{label} (hex={}): {diff}", hex(input)));
            if failures.len() >= 25 {
                break;
            }
        }
    }
    assert!(
        failures.is_empty(),
        "single-byte string/key divergences ({}):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );
}
