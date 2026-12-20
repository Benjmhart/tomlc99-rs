#![forbid(unsafe_code)]

use tomlc99_rs::{
    RawValue, ScalarType, TimestampKind, parse_float, parse_int, parse_string, parse_timestamp,
    ucs_to_utf8, utf8_to_ucs,
};

#[test]
fn upstream_utf8_unit_test_vectors() {
    for (code, bytes) in [
        (0x80, &b"\xc2\x80"[..]),
        (0x7ff, &b"\xdf\xbf"[..]),
        (0x800, &b"\xe0\xa0\x80"[..]),
        (0xfffd, &b"\xef\xbf\xbd"[..]),
        (0x10000, &b"\xf0\x90\x80\x80"[..]),
        (0x1fffff, &b"\xf7\xbf\xbf\xbf"[..]),
        (0x200000, &b"\xf8\x88\x80\x80\x80"[..]),
        (0x3ffffff, &b"\xfb\xbf\xbf\xbf\xbf"[..]),
        (0x4000000, &b"\xfc\x84\x80\x80\x80\x80"[..]),
        (0x7fffffff, &b"\xfd\xbf\xbf\xbf\xbf\xbf"[..]),
    ] {
        assert_eq!(ucs_to_utf8(code).unwrap(), bytes);
        assert_eq!(utf8_to_ucs(bytes), Some((code, bytes.len())));
    }
    for invalid in [-1, 0xd800, 0xdfff, 0xfffe, 0xffff, 0x80000000] {
        assert_eq!(ucs_to_utf8(invalid), None);
    }
    assert_eq!(utf8_to_ucs(b"\x80"), None);
    assert_eq!(utf8_to_ucs(b"\xe0\x80"), None);
    assert_eq!(utf8_to_ucs(b""), None);
}

#[test]
fn strings_match_toml_and_upstream_extended_ucs() {
    assert_eq!(parse_string(br#""hello""#).unwrap(), b"hello");
    assert_eq!(parse_string(br#"'literal\n'"#).unwrap(), b"literal\\n");
    assert_eq!(
        parse_string(br#""\b\t\n\f\r\"\\\u0041\u20AC""#).unwrap(),
        b"\x08\t\n\x0c\r\"\\A\xe2\x82\xac"
    );
    assert_eq!(
        parse_string(b"\"\\U001FFFFF\"").unwrap(),
        b"\xf7\xbf\xbf\xbf"
    );
    assert_eq!(parse_string(b"\"\\U00000041\"").unwrap(), b"A");
    assert_eq!(parse_string(b"\"\\uabcd\""), None); // upstream accepts uppercase hex only
    assert_eq!(parse_string(b"\"\\q\""), None);
    assert_eq!(parse_string(b"\"\\uD800\""), None);
    assert_eq!(parse_string(b"\"\x01\""), None);
    assert_eq!(parse_string(b"'\x01'"), None);
}

#[test]
fn multiline_strings_trim_and_fold_expected_newlines() {
    assert_eq!(
        parse_string(b"\"\"\"\nhello\nworld\"\"\"").unwrap(),
        b"hello\nworld"
    );
    assert_eq!(
        parse_string(b"'''\r\nhello\r\nworld'''").unwrap(),
        b"hello\r\nworld"
    );
    assert_eq!(parse_string(b"\"\"\"a\\ \n  b\"\"\"").unwrap(), b"ab");
    assert_eq!(parse_string(b"\"\"\"a\\\n  b\"\"\"").unwrap(), b"ab");
}

#[test]
fn integers_cover_bases_underscores_signs_and_limits() {
    for (raw, expected) in [
        (&b"0"[..], 0),
        (b"-0", 0),
        (b"+42", 42),
        (b"-42", -42),
        (b"1_000_000", 1_000_000),
        (b"0xdeadBEEF", 0xdeadbeef),
        (b"0o755", 0o755),
        (b"0b1010_0101", 0b1010_0101),
        (b"9223372036854775807", i64::MAX),
        (b"-9223372036854775808", i64::MIN),
        // Observable strtoll quirks retained by tomlc99: a base prefix with
        // no digits (or an empty string) is 0, but a lone sign is invalid.
        (b"", 0),
        (b"0x", 0),
        (b"0x_dead", 0xdead),
        (b"0x+1", 1),
        (b"0x-1", -1),
        (b"0b+1", 1),
        (b"0o+7", 7),
        (b"0x0x1", 1),
        (b"0x-0x1", -1),
        (b"0x+0x1", 1),
        (b"0x0X1", 1),
    ] {
        assert_eq!(parse_int(raw), Some(expected), "{raw:?}");
    }
    for raw in [
        &b"01"[..],
        b"00",
        b"_1",
        b"1_",
        b"1__0",
        b"+",
        b"-",
        b"--0",
        b"+-0",
        b"1+2",
        b"0x0x",
        b"9223372036854775808",
        b"-9223372036854775809",
        b"0y10",
    ] {
        assert_eq!(parse_int(raw), None, "{raw:?}");
    }
}

#[test]
fn floats_cover_specials_exponents_and_validation() {
    for (raw, expected) in [
        (&b"0.0"[..], 0.0),
        (b"-0.0", -0.0),
        (b"+1.5", 1.5),
        (b"1_000.000_1", 1000.0001),
        (b"1e2", 100.0),
        (b"-2E-2", -0.02),
        (b"inf", f64::INFINITY),
        (b"+INFINITY", f64::INFINITY),
        (b"-inf", f64::NEG_INFINITY),
    ] {
        assert_eq!(parse_float(raw), Some(expected), "{raw:?}");
    }
    assert!(parse_float(b"nan").unwrap().is_nan());
    assert!(parse_float(b"-NaN").unwrap().is_nan());
    // Zero with an exponent is still exactly zero, not underflow.
    assert_eq!(parse_float(b"0e6"), Some(0.0));
    assert_eq!(parse_float(b"0e-999"), Some(0.0));
    assert_eq!(parse_float(b"0.0e5"), Some(0.0));
    // A 100-byte value whose underscores shrink below the C oracle's 100-byte
    // buffer is still a float; the length limit applies after stripping.
    let long = format!("1_{}_0", "9".repeat(96));
    assert_eq!(long.len(), 100);
    assert_eq!(parse_float(long.as_bytes()), Some(2e97));
    for raw in [
        &b"01.0"[..],
        b".5",
        b"1.",
        b"1__0.0",
        b"1e999",
        b"1e-999",
        b"0x1p2",
    ] {
        assert_eq!(parse_float(raw), None, "{raw:?}");
    }
}

#[test]
fn timestamps_preserve_optional_components_and_upstream_weak_validation() {
    let datetime = parse_timestamp(b"1979-05-27T07:32:00.999Z").unwrap();
    assert_eq!(datetime.kind(), TimestampKind::DateTime);
    assert_eq!(
        (datetime.year, datetime.month, datetime.day),
        (Some(1979), Some(5), Some(27))
    );
    assert_eq!(
        (datetime.hour, datetime.minute, datetime.second),
        (Some(7), Some(32), Some(0))
    );
    assert_eq!(datetime.millisecond, Some(999));
    assert_eq!(datetime.offset.as_deref(), Some("Z"));
    assert_eq!(
        parse_timestamp(b"1979-05-27").unwrap().kind(),
        TimestampKind::DateLocal
    );
    assert_eq!(
        parse_timestamp(b"07:32:00.123456").unwrap().millisecond,
        Some(123)
    );
    assert_eq!(
        parse_timestamp(b"1979-05-27 07:32:00+05")
            .unwrap()
            .offset
            .as_deref(),
        Some("+05")
    );
    assert!(parse_timestamp(b"1979-05-27 07:32:00+0530").is_none());
    assert_eq!(
        parse_timestamp(b"1979-05-27t07:32:00-07:30")
            .unwrap()
            .offset
            .as_deref(),
        Some("-07:30")
    );
    assert!(parse_timestamp(b"9999-99-99T99:99:99Z").is_some()); // no range check in C
    assert!(parse_timestamp(b"1979-05-27T").is_none());
    assert!(parse_timestamp(b"1979-05-27X07:32:00").is_none());
    assert!(parse_timestamp(b"").is_some()); // upstream's empty timestamp conversion quirk
}

#[test]
fn raw_values_expose_type_and_typed_access() {
    let integer = RawValue::new(b"0x10".to_vec());
    assert_eq!(integer.scalar_type(), ScalarType::Integer);
    assert_eq!(integer.to_int(), Some(16));
    assert_eq!(integer.to_float(), None);
    let string = RawValue::new(b"\"cat\"".to_vec());
    assert_eq!(string.to_string().as_deref(), Some("cat"));
    assert_eq!(string.scalar_type(), ScalarType::String);
    assert_eq!(RawValue::new(b"true".to_vec()).to_bool(), Some(true));
}
