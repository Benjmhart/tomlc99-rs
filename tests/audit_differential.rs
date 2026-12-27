#![forbid(unsafe_code)]

#[path = "common/audit.rs"]
mod audit;

use audit::{
    compare_parse_outputs, format_rust_ucs_to_utf8, format_rust_utf8_to_ucs,
    format_scalar_direct_dump, hex, parse_c_scalar_line, run_oracle_lines,
};
use std::io::Cursor;
use std::time::{Duration, Instant};
use tomlc99_rs::{parse, parse_bytes, parse_file, parse_reader};

const SEED: u64 = 0x71a0_d1ff_62ce_93c0;
const DOC_STRUCTURED: usize = 8_000;
const DOC_MUTATED: usize = 16_000;
const DOC_RAW: usize = 6_000;
const DOC_DEEP: usize = 2_000;
const FILE_CASES: usize = 1_000;
const SCALAR_CASES: usize = 12_000;
const UTF8_CASES: usize = 3_000;
const UCS_CASES: usize = 3_000;
const EXPECTED_TOTAL: usize = DOC_STRUCTURED
    + DOC_MUTATED
    + DOC_RAW
    + DOC_DEEP
    + FILE_CASES
    + SCALAR_CASES
    + UTF8_CASES
    + UCS_CASES;

const MAX_INPUT_DURATION: Duration = Duration::from_secs(1);

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next_u64() % limit as u64) as usize
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn gen_key_bytes(rng: &mut Rng) -> Vec<u8> {
    match rng.below(10) {
        0..=3 => {
            let len = 1 + rng.below(6);
            let alpha = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
            (0..len).map(|_| *rng.pick(alpha)).collect()
        }
        4 => {
            let inner = *rng.pick(&[
                &b""[..],
                b"a.b",
                b"a b",
                b"k=v",
                b"\\n",
                b"\\u0041",
                b"\\u0000\\n",
                b"\\uD800",
                b"\\uabcd",
                b"\\U001FFFFF",
                b"\\x",
                b"\x01",
                b"\xff",
            ]);
            let mut out = vec![b'"'];
            out.extend_from_slice(inner);
            out.push(b'"');
            out
        }
        5 => {
            let inner = *rng.pick(&[&b""[..], b"a.b", b"\"q\"", b"\\n", b"\xff", b"\x01"]);
            let mut out = vec![b'\''];
            out.extend_from_slice(inner);
            out.push(b'\'');
            out
        }
        6 => b"\"\"\"k\\\nx\"\"\"".to_vec(),
        7 => b"'''k'''".to_vec(),
        8 => b"k".to_vec(),
        _ => format!("k{}", rng.below(5)).into_bytes(),
    }
}

fn gen_hex_float_scalar(rng: &mut Rng) -> Vec<u8> {
    let ws = *rng.pick(&[
        &b" "[..],
        b"\t",
        b"\x0b",
        b"\x0c",
        b"\r",
        b"\n",
        b" \t",
        b" ",
        b"",
    ]);
    let sign = *rng.pick(&[&b""[..], b"+", b"-"]);
    let prefix = if rng.next_bool() { b"0x" } else { b"0X" };
    let p_ch = if rng.next_bool() { 'p' } else { 'P' };
    let body = match rng.below(4) {
        0 => {
            // Random hex mantissa with optional dot surrounded by ASCII decimal digits
            // so inputs pass both the C dot check and exercise hex float parsing.
            let hex_digits = b"0123456789abcdefABCDEF";
            let dec_digits = b"0123456789";
            let mut m = String::new();
            if rng.next_bool() {
                let int_len = 1 + rng.below(8);
                for i in 0..int_len {
                    let ch = if i == int_len - 1 {
                        *rng.pick(dec_digits)
                    } else {
                        *rng.pick(hex_digits)
                    };
                    m.push(ch as char);
                }
                if rng.below(3) != 0 {
                    m.push('.');
                    let frac_len = 1 + rng.below(10);
                    for i in 0..frac_len {
                        let ch = if i == 0 {
                            *rng.pick(dec_digits)
                        } else {
                            *rng.pick(hex_digits)
                        };
                        m.push(ch as char);
                    }
                }
            } else {
                let len = 1 + rng.below(18);
                for _ in 0..len {
                    m.push(*rng.pick(hex_digits) as char);
                }
            }
            let exp = (rng.below(2105) as i64) - 1078;
            let exp_sign = if exp >= 0 && rng.next_bool() { "+" } else { "" };
            format!("{m}{p_ch}{exp_sign}{exp}")
        }
        1 => {
            // Exact round-to-nearest-even ties (53 significand bits + guard bit 1, sticky 0).
            let mid = rng.next_u64() & 0x0000_ffff_ffff_ffff;
            let lsb = rng.below(16);
            let exp = (rng.below(1900) as i64) - 950;
            if rng.next_bool() {
                format!("1{mid:012x}{lsb:x}8{p_ch}{exp}")
            } else {
                format!("1.{mid:012x}{lsb:x}8{p_ch}{exp}")
            }
        }
        2 => {
            // Subnormal and min-normal boundary range (-1075..=-1022).
            let pick = rng.below(4);
            if pick == 0 {
                let tail = *rng.pick(&["7", "8", "9", "f"]);
                format!("1fffffffffffff{tail}{p_ch}-1079")
            } else if pick == 1 {
                let tail = *rng.pick(&["e", "f"]);
                format!("1ffffffffffff{tail}{p_ch}-1075")
            } else {
                let exp = -1075 + rng.below(54) as i64;
                let nib = 1 + rng.below(15);
                format!("{nib:x}{p_ch}{exp}")
            }
        }
        _ => {
            // Huge positive and negative exponents to stress overflow saturation.
            let mant = *rng.pick(&["10", "0.1", "1", "f"]);
            let esign = if rng.next_bool() {
                if rng.next_bool() { "+" } else { "" }
            } else {
                "-"
            };
            let mag = *rng.pick(&["99999999999999999999", "10000000000000000000"]);
            format!("{mant}{p_ch}{esign}{mag}")
        }
    };
    let mut out = Vec::with_capacity(ws.len() + sign.len() + prefix.len() + body.len());
    out.extend_from_slice(ws);
    out.extend_from_slice(sign);
    out.extend_from_slice(prefix);
    out.extend_from_slice(body.as_bytes());
    out
}

fn gen_nan_payload_scalar(rng: &mut Rng) -> Vec<u8> {
    let ws = *rng.pick(&[&b""[..], b" ", b"\t", b"\x0b"]);
    let sign = *rng.pick(&[&b""[..], b"+", b"-"]);
    let name = *rng.pick(&[&b"nan"[..], b"NaN", b"NAN"]);
    let tag = match rng.below(6) {
        0 => format!("{}", rng.next_u64()),
        1 => format!("{}", rng.next_u64() as u128 + u64::MAX as u128),
        2 => {
            let v = if rng.next_bool() {
                rng.next_u64()
            } else {
                rng.below(0o10000) as u64
            };
            format!("0{v:o}")
        }
        3 => {
            let px = if rng.next_bool() { "0x" } else { "0X" };
            let v = match rng.below(4) {
                0 => rng.next_u64(),
                1 => 0x0004_0000_0000_0000 | (rng.next_u64() & 0x0003_ffff_ffff_ffff),
                2 => 0x0007_ffff_ffff_ffff,
                _ => 0x0008_0000_0000_0000 | rng.next_u64(),
            };
            format!("{px}{v:x}")
        }
        4 => (*rng.pick(&["", "0", "08", "078", "0x", "12a", "abc_1"])).to_owned(),
        _ => {
            let digits = rng.below(8);
            format!("0x{:x}", (rng.next_u64() >> (64 - (digits + 1) * 4)))
        }
    };
    let mut out = Vec::new();
    out.extend_from_slice(ws);
    out.extend_from_slice(sign);
    out.extend_from_slice(name);
    out.push(b'(');
    out.extend_from_slice(tag.as_bytes());
    out.push(b')');
    out
}

fn gen_leading_zero_int_scalar(rng: &mut Rng) -> Vec<u8> {
    let ws = *rng.pick(&[&b" "[..], b"\t", b"\x0b", b"\x0c", b"\r", b"\n"]);
    let sign = *rng.pick(&[&b""[..], b"+", b"-"]);
    let body = match rng.below(4) {
        0 => {
            // Leading-zero octal integer under base = 0.
            let len = 1 + rng.below(18);
            let mut s = String::from("0");
            for _ in 0..len {
                s.push((b'0' + rng.below(8) as u8) as char);
            }
            s
        }
        1 => {
            // Leading-zero invalid octal (contains 8 or 9).
            format!("0{}8{}", rng.below(100), rng.below(10))
        }
        2 => {
            // Whitespace + optional sign + 0x/0X hex integer.
            let px = if rng.next_bool() { "0x" } else { "0X" };
            format!("{px}{:x}", rng.next_u64())
        }
        _ => {
            // Base prefix followed by whitespace and digits.
            let px = *rng.pick(&["0x", "0o", "0b"]);
            let inner_ws = *rng.pick(&[" ", "\t", "\x0b"]);
            match px {
                "0b" => format!("{px}{inner_ws}{:b}", rng.below(0x10000)),
                "0o" => format!("{px}{inner_ws}{:o}", rng.below(0x100000)),
                _ => format!("{px}{inner_ws}{:x}", rng.below(0x100000)),
            }
        }
    };
    let mut out = Vec::new();
    if rng.below(4) != 0 {
        out.extend_from_slice(ws);
    }
    out.extend_from_slice(sign);
    out.extend_from_slice(body.as_bytes());
    out
}

fn gen_scalar_bytes(rng: &mut Rng) -> Vec<u8> {
    match rng.below(27) {
        0 => b"true".to_vec(),
        1 => b"false".to_vec(),
        2 => format!("{}", rng.next_u64() as i64).into_bytes(),
        3 => format!("0x{:X}", rng.next_u64()).into_bytes(),
        4 => format!("0o{:o}", rng.next_u64()).into_bytes(),
        5 => format!("0b{:b}", rng.next_u64() & 0xffff_ffff).into_bytes(),
        6 => {
            let edge = *rng.pick(&[
                &b"0"[..],
                b"-0",
                b"+0",
                b"01",
                b"00",
                b"+",
                b"-",
                b"_",
                b"_1",
                b"1_",
                b"1__0",
                b"--0",
                b"+-0",
                b"0x",
                b"0o",
                b"0b",
                b"-0x",
                b"0x+1",
                b"0x-1",
                b"0x0x1",
                b"0x-0x1",
                b"0x0X1",
                b"0x0x",
                b"0b+1",
                b"0o+7",
                b"9223372036854775807",
                b"-9223372036854775808",
                b"9223372036854775808",
                b"-9223372036854775809",
            ]);
            edge.to_vec()
        }
        7 => format!("0b{}1", "0_".repeat(45 + rng.below(15))).into_bytes(),
        8 => format!("{}.{:03}", rng.below(10_000), rng.below(1_000)).into_bytes(),
        9 => format!(
            "{}e{}{}",
            rng.below(1000),
            if rng.next_bool() { "+" } else { "-" },
            rng.below(420)
        )
        .into_bytes(),
        10 => {
            let f = *rng.pick(&[
                &b"0.0"[..],
                b"-0.0",
                b"+0.0",
                b"0e6",
                b"0e-999",
                b"-0e999",
                b"0.0e5",
                b"0.0e-999",
                b"1e999",
                b"1e-999",
                b"1e-320",
                b"2.2250738585072014e-308",
                b"2.2250738585072012e-308",
                b"-2.225073858507201259e-308",
                b"2.2250738585072011e-308",
                b"2.2250738585072009e-308",
                b"1.7976931348623157e+308",
                b"1.7976931348623159e+308",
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
                b"01.0",
                b".5",
                b"1.",
                b"1__0.0",
                b"0x1p2",
                b"1_000.000_1",
            ]);
            f.to_vec()
        }
        11 => format!("1_{}_0", "9".repeat(94 + rng.below(10))).into_bytes(),
        12 => {
            let ts = *rng.pick(&[
                &b"1979-05-27"[..],
                b"07:32:00",
                b"07:32:00.",
                b"07:32:00.1",
                b"07:32:00.123456",
                b"07:32:00Z",
                b"07:32:00z",
                b"07:32:00+05",
                b"07:32:00+05:30",
                b"07:32:00+0530",
                b"1979-05-27T07:32:00Z",
                b"1979-05-27t07:32:00.999z",
                b"1979-05-27 07:32:00-07:30",
                b"1979-05-27 07:32:00+05",
                b"1979-05-27T99:99:99Z",
                b"1979-05-27T",
                b"1979-05-27X07:32:00",
                b"0000-00-00 00:00:00.000+00:00",
            ]);
            ts.to_vec()
        }
        13..=16 => {
            let esc = *rng.pick(&[
                &b""[..],
                b"hello",
                b"a\\nb\\tc",
                b"\\b\\t\\n\\f\\r\\\"\\\\",
                b"\\u0041",
                b"\\u20AC",
                b"\\uabcd",
                b"\\uD800",
                b"\\uFFFE",
                b"\\U001FFFFF",
                b"\\U7FFFFFFF",
                b"\\U80000000",
                b"\\u0000after",
                b"\\q",
                b"\\u12",
                b"\x01",
                b"\x7f",
                b"\xc3\xa9",
                b"\xff",
            ]);
            let mut out = vec![b'"'];
            out.extend_from_slice(esc);
            out.push(b'"');
            out
        }
        17..=19 => {
            let inner = *rng.pick(&[
                &b""[..],
                b"lit\\n",
                b"\x01",
                b"\x7f",
                b"\x80",
                b"\xff",
                b"'''",
            ]);
            let mut out = vec![b'\''];
            out.extend_from_slice(inner);
            out.push(b'\'');
            out
        }
        20 => {
            let inner = *rng.pick(&[
                &b"\na\\\n  b"[..],
                b"\r\na\\ \t\r\n  b",
                b"a\\\"\"\"b",
                b"a\\q",
                b"\n\x01",
                b"\"hello\"",
            ]);
            let mut out = b"\"\"\"".to_vec();
            out.extend_from_slice(inner);
            out.extend_from_slice(b"\"\"\"");
            out
        }
        21 => {
            let inner = *rng.pick(&[&b"\nline1\nline2"[..], b"\r\nx", b"'a''b'", b"\x01"]);
            let mut out = b"'''".to_vec();
            out.extend_from_slice(inner);
            out.extend_from_slice(b"'''");
            out
        }
        22 => format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}+{:02}:{:02}",
            rng.below(10000),
            rng.below(100),
            rng.below(100),
            rng.below(100),
            rng.below(100),
            rng.below(100),
            rng.below(1000),
            rng.below(100),
            rng.below(100)
        )
        .into_bytes(),
        23 => gen_hex_float_scalar(rng),
        24 => gen_nan_payload_scalar(rng),
        25 => gen_leading_zero_int_scalar(rng),
        _ => {
            let len = rng.below(5);
            let chars = b"0123456789abcdefABCDEFxXoObBpPeE+-_.,:TtZz'\"\\ \t";
            (0..len).map(|_| *rng.pick(chars)).collect()
        }
    }
}

fn gen_value_bytes(rng: &mut Rng, depth: usize, out: &mut Vec<u8>) {
    if depth == 0 || rng.below(3) > 0 {
        out.extend_from_slice(&gen_scalar_bytes(rng));
        return;
    }
    if rng.next_bool() {
        out.push(b'[');
        let n = rng.below(5);
        for i in 0..n {
            if i > 0 {
                out.push(b',');
            }
            if rng.below(8) == 0 {
                out.push(b'\n');
            }
            gen_value_bytes(rng, depth - 1, out);
        }
        if rng.below(4) == 0 {
            out.push(b',');
        }
        out.push(b']');
    } else {
        out.push(b'{');
        let n = rng.below(4);
        for i in 0..n {
            if i > 0 {
                out.push(b',');
            }
            out.extend_from_slice(&gen_key_bytes(rng));
            out.push(b'=');
            gen_value_bytes(rng, depth - 1, out);
        }
        if rng.below(6) == 0 {
            out.push(b',');
        }
        out.push(b'}');
    }
}

fn gen_document(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    let nl = if rng.below(5) == 0 {
        &b"\r\n"[..]
    } else {
        &b"\n"[..]
    };
    if rng.below(10) == 0 {
        out.extend_from_slice(b"# leading comment");
        out.extend_from_slice(nl);
    }
    let root_entries = rng.below(5);
    for _ in 0..root_entries {
        if rng.below(4) == 0 {
            out.extend_from_slice(&gen_key_bytes(rng));
            out.push(b'.');
        }
        out.extend_from_slice(&gen_key_bytes(rng));
        out.extend_from_slice(b" = ");
        gen_value_bytes(rng, 2, &mut out);
        if rng.below(6) == 0 {
            out.extend_from_slice(b" # tail");
        }
        out.extend_from_slice(nl);
    }
    let sections = rng.below(4);
    for _ in 0..sections {
        let is_arr = rng.below(3) == 0;
        out.extend_from_slice(if is_arr { b"[[" } else { b"[" });
        let max_segs = if rng.below(12) == 0 { 11 } else { 4 };
        let segs = 1 + rng.below(max_segs);
        for s in 0..segs {
            if s > 0 {
                out.push(b'.');
            }
            out.extend_from_slice(&gen_key_bytes(rng));
        }
        out.extend_from_slice(if is_arr { b"]]" } else { b"]" });
        out.extend_from_slice(nl);
        let kvs = rng.below(4);
        for _ in 0..kvs {
            out.extend_from_slice(&gen_key_bytes(rng));
            out.push(b'=');
            gen_value_bytes(rng, 2, &mut out);
            out.extend_from_slice(nl);
        }
    }
    out
}

fn mutate_bytes(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut buf = base.to_vec();
    let splices: &[&[u8]] = &[
        b"[",
        b"]",
        b"[[",
        b"]]",
        b"{",
        b"}",
        b".",
        b",",
        b"=",
        b"\"",
        b"\"\"\"",
        b"'",
        b"'''",
        b"\\",
        b"#",
        b"\n",
        b"\r\n",
        b"\0",
        b"\x01",
        b"\x7f",
        b"\xef\xbb\xbf",
        b"\xc0\x80",
        b"\xff\xfe",
        b"\\uD800",
        b"\\u0000",
        b"0x",
        b"0b",
        b"0o",
        b"_",
        b"+",
        b"-",
    ];
    let ops = 1 + rng.below(4);
    for _ in 0..ops {
        match rng.below(7) {
            0 if !buf.is_empty() => {
                // truncation
                let at = rng.below(buf.len() + 1);
                buf.truncate(at);
            }
            1 if !buf.is_empty() => {
                // bit flip
                let idx = rng.below(buf.len());
                let bit = 1u8 << rng.below(8);
                buf[idx] ^= bit;
            }
            2 if !buf.is_empty() => {
                // delete byte
                let idx = rng.below(buf.len());
                buf.remove(idx);
            }
            3 => {
                // insert splice
                let idx = if buf.is_empty() {
                    0
                } else {
                    rng.below(buf.len() + 1)
                };
                let sp = *rng.pick(splices);
                buf.splice(idx..idx, sp.iter().copied());
            }
            4 if !buf.is_empty() => {
                // replace byte with arbitrary byte
                let idx = rng.below(buf.len());
                buf[idx] = rng.next_u64() as u8;
            }
            5 => {
                // prepend odd encoding / BOM / NUL
                let prefix = *rng.pick(&[&b"\xef\xbb\xbf"[..], b"\0", b"\xff", b"\x0d", b" \t"]);
                buf.splice(0..0, prefix.iter().copied());
            }
            _ if buf.len() >= 2 => {
                // swap two bytes
                let a = rng.below(buf.len());
                let b = rng.below(buf.len());
                buf.swap(a, b);
            }
            _ => {
                buf.push(rng.next_u64() as u8);
            }
        }
    }
    buf
}

fn gen_raw_input(rng: &mut Rng, idx: usize) -> Vec<u8> {
    if idx < 10 {
        return match idx {
            0 => Vec::new(),
            1 => vec![0],
            2 => format!("a = \"{}\"\n", "x".repeat(32_768)).into_bytes(),
            3 => format!("a = [{}]\n", "1,".repeat(4_000)).into_bytes(),
            4 => (0..500)
                .map(|i| format!("k{i} = {i}\n"))
                .collect::<String>()
                .into_bytes(),
            5 => format!("a = '{}'\n", "y".repeat(65_536)).into_bytes(),
            6 => vec![b'\n'; 1000],
            7 => vec![b' '; 2048],
            8 => format!("a = 0b{}1\n", "0_".repeat(200)).into_bytes(),
            _ => format!("a = {}\n", "9".repeat(200)).into_bytes(),
        };
    }
    let palette: &[u8] = b"ab0129[]{}.,=\\\"'#_+-:TtZz \t\r\n\x01\x7f\x80\xc0\xe0\xf0\xff\0";
    let len = match rng.below(10) {
        0 => 0,
        1..=5 => rng.below(64),
        6..=8 => 64 + rng.below(512),
        _ => 512 + rng.below(3584),
    };
    if rng.next_bool() {
        (0..len).map(|_| *rng.pick(palette)).collect()
    } else {
        (0..len).map(|_| rng.next_u64() as u8).collect()
    }
}

fn gen_deep_input(rng: &mut Rng, idx: usize) -> Vec<u8> {
    let depth = 1 + rng.below(if idx % 20 == 0 { 128 } else { 48 });
    match idx % 4 {
        0 => {
            let mut s = String::from("a = ");
            for _ in 0..depth {
                s.push('[');
            }
            s.push('1');
            for _ in 0..depth {
                s.push(']');
            }
            s.push('\n');
            s.into_bytes()
        }
        1 => {
            let mut s = String::from("a = ");
            for _ in 0..depth {
                s.push_str("{k=");
            }
            s.push('1');
            for _ in 0..depth {
                s.push('}');
            }
            s.push('\n');
            s.into_bytes()
        }
        2 => {
            let mut s = String::new();
            for i in 0..depth {
                if i > 0 {
                    s.push('.');
                }
                s.push('a');
            }
            s.push_str(" = 1\n");
            s.into_bytes()
        }
        _ => {
            let mut s = String::from("[");
            for i in 0..depth {
                if i > 0 {
                    s.push('.');
                }
                s.push('t');
            }
            s.push_str("]\nx = 1\n");
            s.into_bytes()
        }
    }
}

fn mutate_bytes_nul_free(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut buf: Vec<u8> = base.iter().copied().filter(|&b| b != 0).collect();
    let splices: &[&[u8]] = &[
        b"[", b"]", b"{", b"}", b".", b",", b"=", b"\"", b"\"\"\"", b"'", b"'''", b"\\", b"#",
        b"\n", b"\r\n", b"\x01", b"\x7f", b"\\uD800", b"\\u0000", b"0x", b"0b", b"0o", b"_", b"+",
        b"-", b" ", b"\t", b"nan(", b")", b"p+", b"p-",
    ];
    let ops = 1 + rng.below(3);
    for _ in 0..ops {
        match rng.below(5) {
            0 if !buf.is_empty() => {
                let at = rng.below(buf.len() + 1);
                buf.truncate(at);
            }
            1 if !buf.is_empty() => {
                let idx = rng.below(buf.len());
                let bit = 1u8 << rng.below(8);
                let next = buf[idx] ^ bit;
                buf[idx] = if next == 0 { b'_' } else { next };
            }
            2 if !buf.is_empty() => {
                let idx = rng.below(buf.len());
                buf.remove(idx);
            }
            3 => {
                let idx = if buf.is_empty() {
                    0
                } else {
                    rng.below(buf.len() + 1)
                };
                let sp = *rng.pick(splices);
                buf.splice(idx..idx, sp.iter().copied());
            }
            _ if !buf.is_empty() => {
                let idx = rng.below(buf.len());
                buf[idx] = (1 + rng.below(255)) as u8;
            }
            _ => {
                buf.push((1 + rng.below(255)) as u8);
            }
        }
    }
    buf
}

/// Direct scalar inputs are generated NUL-free because the C `toml_rto*` API
/// takes NUL-terminated C strings. Every generated input is compared against C.
fn gen_scalar_api_input(rng: &mut Rng) -> Vec<u8> {
    if rng.below(5) == 0 {
        let len = rng.below(128);
        (0..len).map(|_| (1 + rng.below(255)) as u8).collect()
    } else {
        let base = gen_scalar_bytes(rng);
        if rng.next_bool() {
            mutate_bytes_nul_free(rng, &base)
        } else {
            base
        }
    }
}

fn gen_utf8_input(rng: &mut Rng) -> Vec<u8> {
    match rng.below(4) {
        0 => {
            // Valid encoded codepoints across 1..6 byte historical ranges
            let code = match rng.below(6) {
                0 => rng.below(0x80) as i64,
                1 => (0x80 + rng.below(0x780)) as i64,
                2 => (0x800 + rng.below(0xf800)) as i64,
                3 => (0x10000 + rng.below(0x1f0000)) as i64,
                4 => (0x200000 + rng.below(0x3e00000)) as i64,
                _ => (0x4000000 + (rng.next_u64() % 0x7c000000) as usize) as i64,
            };
            tomlc99_rs::ucs_to_utf8(code).unwrap_or_else(|| vec![0x80])
        }
        1 => {
            let len = rng.below(9);
            (0..len).map(|_| rng.next_u64() as u8).collect()
        }
        2 => {
            // Valid prefix truncated by 1..=len
            let lead = *rng.pick(&[
                0xc0u8, 0xc2, 0xdf, 0xe0, 0xef, 0xf0, 0xf7, 0xf8, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
            ]);
            let mut v = vec![lead];
            let tail = rng.below(6);
            for _ in 0..tail {
                v.push(0x80 | (rng.next_u64() as u8 & 0x3f));
            }
            v
        }
        _ => {
            let len = 1 + rng.below(7);
            let mut v = vec![rng.next_u64() as u8];
            for _ in 1..len {
                let b = if rng.next_bool() {
                    0x80 | (rng.next_u64() as u8 & 0x3f)
                } else {
                    rng.next_u64() as u8
                };
                v.push(b);
            }
            v
        }
    }
}

fn gen_ucs_code(rng: &mut Rng) -> i64 {
    match rng.below(10) {
        0 => -(1 + rng.below(0x1000) as i64),
        1 => rng.below(0x80) as i64,
        2 => (0x80 + rng.below(0x780)) as i64,
        3 => (0xd7f0 + rng.below(0x820)) as i64, // around surrogates
        4 => (0xfff0 + rng.below(0x30)) as i64,  // around noncharacters
        5 => (0x10000 + rng.below(0x1f0000)) as i64,
        6 => (0x200000 + rng.below(0x3e00000)) as i64,
        7 => (0x4000000 + (rng.next_u64() % 0x7c000000) as usize) as i64,
        8 => 0x7fffffff + (rng.below(1000) as i64) - 500,
        _ => rng.next_u64() as i64,
    }
}

#[test]
fn audit_differential_fuzz_50k_matches_c() {
    let handle = std::thread::Builder::new()
        .name("audit_differential_50k".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let start_all = Instant::now();
            let mut rng = Rng(SEED);
            let mut parse_str_checked = 0usize;
            let mut non_utf8_bytes_only = 0usize;
            let mut total_cases = 0usize;
            let mut failures = Vec::new();
            let max_failures = 60usize;

            // 1. Document parsing cases (structured + mutated + raw + deep)
            let mut doc_inputs: Vec<(&'static str, Vec<u8>)> =
                Vec::with_capacity(DOC_STRUCTURED + DOC_MUTATED + DOC_RAW + DOC_DEEP);
            for _ in 0..DOC_STRUCTURED {
                doc_inputs.push(("structured", gen_document(&mut rng)));
            }
            for _ in 0..DOC_MUTATED {
                let base = gen_document(&mut rng);
                doc_inputs.push(("mutated", mutate_bytes(&mut rng, &base)));
            }
            for i in 0..DOC_RAW {
                doc_inputs.push(("raw", gen_raw_input(&mut rng, i)));
            }
            for i in 0..DOC_DEEP {
                doc_inputs.push(("deep", gen_deep_input(&mut rng, i)));
            }

            let doc_queries: Vec<String> = doc_inputs
                .iter()
                .map(|(_, b)| format!("P {}", hex(b)))
                .collect();
            let doc_c_lines = run_oracle_lines(&doc_queries);
            for (idx, ((cat, input), c_line)) in
                doc_inputs.iter().zip(&doc_c_lines).enumerate()
            {
                let t0 = Instant::now();
                let res = parse_bytes(input);
                let elapsed = t0.elapsed();
                assert!(
                    elapsed <= MAX_INPUT_DURATION,
                    "seed={SEED:#x} {cat}[{idx}] hung for {elapsed:?} hex={}",
                    hex(input)
                );
                if let Err(diff) = compare_parse_outputs(res.clone(), c_line) {
                    if failures.len() < max_failures {
                        failures.push(format!(
                            "seed={SEED:#x} {cat}[{idx}] hex={}:\n{diff}",
                            hex(input)
                        ));
                    }
                }
                if let Ok(text) = std::str::from_utf8(input) {
                    let s_res = parse(text);
                    if s_res != res && failures.len() < max_failures {
                        failures.push(format!(
                            "seed={SEED:#x} {cat}[{idx}] parse() != parse_bytes() hex={}",
                            hex(input)
                        ));
                    }
                    parse_str_checked += 1;
                } else {
                    non_utf8_bytes_only += 1;
                }
                total_cases += 1;
            }

            // 2. File / reader parsing cases vs toml_parse_file
            let mut file_inputs: Vec<Vec<u8>> = Vec::with_capacity(FILE_CASES);
            for i in 0..FILE_CASES {
                let mut input = if i % 4 == 0 {
                    gen_document(&mut rng)
                } else if i % 4 == 1 {
                    let base = gen_document(&mut rng);
                    mutate_bytes(&mut rng, &base)
                } else if i % 4 == 2 {
                    gen_raw_input(&mut rng, i + 10)
                } else {
                    // > 1000 byte chunk boundary stress
                    let mut big = Vec::new();
                    let target = 990 + rng.below(1500);
                    while big.len() < target {
                        big.extend_from_slice(&gen_document(&mut rng));
                    }
                    big.truncate(target);
                    big
                };
                if i == 0 {
                    input.clear();
                }
                file_inputs.push(input);
            }
            let file_queries: Vec<String> = file_inputs
                .iter()
                .map(|b| format!("F {}", hex(b)))
                .collect();
            let file_c_lines = run_oracle_lines(&file_queries);
            let tmp_path = std::env::temp_dir().join(format!(
                "tomlc99_rs_fuzz_{}.toml",
                std::process::id()
            ));
            for (idx, (input, c_line)) in file_inputs.iter().zip(&file_c_lines).enumerate() {
                std::fs::write(&tmp_path, input).expect("write fuzz temp file");
                let t0 = Instant::now();
                let f_res = parse_file(&tmp_path);
                let elapsed = t0.elapsed();
                assert!(
                    elapsed <= MAX_INPUT_DURATION,
                    "seed={SEED:#x} file[{idx}] hung for {elapsed:?} hex={}",
                    hex(input)
                );
                let r_res = parse_reader(Cursor::new(input));
                if let Err(diff) = compare_parse_outputs(f_res, c_line) {
                    if failures.len() < max_failures {
                        failures.push(format!(
                            "seed={SEED:#x} file[{idx}] hex={}:\n{diff}",
                            hex(input)
                        ));
                    }
                }
                if let Err(diff) = compare_parse_outputs(r_res, c_line) {
                    if failures.len() < max_failures {
                        failures.push(format!(
                            "seed={SEED:#x} reader[{idx}] hex={}:\n{diff}",
                            hex(input)
                        ));
                    }
                }
                total_cases += 1;
            }
            let _ = std::fs::remove_file(&tmp_path);

            // 3. Direct scalar conversions vs toml_rto* (NUL-free inputs because
            // C's toml_rto* functions take NUL-terminated C strings).
            let scalar_inputs: Vec<Vec<u8>> = (0..SCALAR_CASES)
                .map(|_| gen_scalar_api_input(&mut rng))
                .collect();
            let scalar_queries: Vec<String> = scalar_inputs
                .iter()
                .map(|b| format!("S {}", hex(b)))
                .collect();
            let scalar_c_lines = run_oracle_lines(&scalar_queries);
            for (idx, (input, c_line)) in
                scalar_inputs.iter().zip(&scalar_c_lines).enumerate()
            {
                let c_dump = parse_c_scalar_line(c_line);
                let t0 = Instant::now();
                let r_dump = format_scalar_direct_dump(input);
                let elapsed = t0.elapsed();
                assert!(
                    elapsed <= MAX_INPUT_DURATION,
                    "seed={SEED:#x} scalar[{idx}] hung for {elapsed:?} hex={}",
                    hex(input)
                );
                if r_dump != c_dump && failures.len() < max_failures {
                    failures.push(format!(
                        "seed={SEED:#x} scalar[{idx}] raw={:?} hex={}:\n  C:    {c_dump}\n  Rust: {r_dump}",
                        String::from_utf8_lossy(input),
                        hex(input)
                    ));
                }
                total_cases += 1;
            }

            // 4. utf8_to_ucs vs toml_utf8_to_ucs
            let utf8_inputs: Vec<Vec<u8>> =
                (0..UTF8_CASES).map(|_| gen_utf8_input(&mut rng)).collect();
            let utf8_queries: Vec<String> = utf8_inputs
                .iter()
                .map(|b| format!("U {}", hex(b)))
                .collect();
            let utf8_c_lines = run_oracle_lines(&utf8_queries);
            for (idx, (input, c_line)) in utf8_inputs.iter().zip(&utf8_c_lines).enumerate() {
                let r_line = format_rust_utf8_to_ucs(input);
                if r_line != *c_line && failures.len() < max_failures {
                    failures.push(format!(
                        "seed={SEED:#x} utf8_to_ucs[{idx}] hex={}:\n  C:    {c_line}\n  Rust: {r_line}",
                        hex(input)
                    ));
                }
                total_cases += 1;
            }

            // 5. ucs_to_utf8 vs toml_ucs_to_utf8
            let ucs_codes: Vec<i64> = (0..UCS_CASES).map(|_| gen_ucs_code(&mut rng)).collect();
            let ucs_queries: Vec<String> =
                ucs_codes.iter().map(|c| format!("C {c}")).collect();
            let ucs_c_lines = run_oracle_lines(&ucs_queries);
            for (idx, (code, c_line)) in ucs_codes.iter().zip(&ucs_c_lines).enumerate() {
                let r_line = format_rust_ucs_to_utf8(*code);
                if r_line != *c_line && failures.len() < max_failures {
                    failures.push(format!(
                        "seed={SEED:#x} ucs_to_utf8[{idx}] code={code:#x}:\n  C:    {c_line}\n  Rust: {r_line}"
                    ));
                }
                total_cases += 1;
            }

            eprintln!(
                "audit_differential: seed={SEED:#x} total={total_cases} \
                 (doc_structured={DOC_STRUCTURED} doc_mutated={DOC_MUTATED} doc_raw={DOC_RAW} \
                 doc_deep={DOC_DEEP} file={FILE_CASES} scalar={SCALAR_CASES} \
                 utf8={UTF8_CASES} ucs={UCS_CASES}) \
                 parse_str_checked={parse_str_checked} non_utf8_bytes_only={non_utf8_bytes_only} \
                 elapsed={:?}",
                start_all.elapsed()
            );
            assert_eq!(total_cases, EXPECTED_TOTAL);
            assert!(total_cases >= 50_000);
            assert!(
                failures.is_empty(),
                "audit_differential found divergences (showing up to {max_failures}):\n{}",
                failures.join("\n===\n")
            );
        })
        .expect("spawn 8 MiB fuzz thread");
    handle.join().expect("fuzz thread panicked");
}
