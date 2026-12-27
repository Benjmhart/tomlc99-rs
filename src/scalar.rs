use crate::ScalarType;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimestampKind {
    DateTime,
    DateTimeLocal,
    DateLocal,
    TimeLocal,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Timestamp {
    pub year: Option<i32>,
    pub month: Option<i32>,
    pub day: Option<i32>,
    pub hour: Option<i32>,
    pub minute: Option<i32>,
    pub second: Option<i32>,
    pub millisecond: Option<i32>,
    pub offset: Option<String>,
}

impl Timestamp {
    pub fn kind(&self) -> TimestampKind {
        match (self.year, self.hour, &self.offset) {
            (Some(_), Some(_), Some(_)) => TimestampKind::DateTime,
            (Some(_), Some(_), None) => TimestampKind::DateTimeLocal,
            (Some(_), _, _) => TimestampKind::DateLocal,
            _ => TimestampKind::TimeLocal,
        }
    }
}

pub fn parse_bool(raw: &[u8]) -> Option<bool> {
    match raw {
        b"true" => Some(true),
        b"false" => Some(false),
        _ => None,
    }
}

fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Emulate `strtoll(buf, &endp, base)` with full-consumption checking, the
/// way tomlc99's `toml_rtoi` uses it after stripping the leading sign, a
/// `0x`/`0o`/`0b` prefix, and underscores. `base` is 0, 16, 8, or 2.
fn parse_strtoll(buf: &[u8], mut base: u32) -> Option<i128> {
    if buf.is_empty() {
        // strtoll("") == 0 and leaves endp at the NUL, so toml_rtoi accepts it.
        return Some(0);
    }
    let mut source = buf;
    while let Some(&first) = source.first() {
        if is_c_space(first) {
            source = &source[1..];
        } else {
            break;
        }
    }
    if source.is_empty() {
        // Whitespace-only input leaves endp at buf (not NUL), so toml_rtoi rejects it.
        return None;
    }
    let mut sign = 1i128;
    if let Some(first) = source.first() {
        match first {
            b'+' => {
                sign = 1;
                source = &source[1..];
            }
            b'-' => {
                sign = -1;
                source = &source[1..];
            }
            _ => {}
        }
    }
    if source.is_empty() {
        return None;
    }
    if base == 0 {
        if source.first() == Some(&b'0') && matches!(source.get(1), Some(b'x' | b'X')) {
            base = 16;
            source = &source[2..];
            if source.is_empty() {
                return None;
            }
        } else if source.first() == Some(&b'0') {
            base = 8;
        } else {
            base = 10;
        }
    } else if base == 16
        && source.first() == Some(&b'0')
        && matches!(source.get(1), Some(b'x' | b'X'))
    {
        source = &source[2..];
        if source.is_empty() {
            return None;
        }
    }
    let mut value = 0i128;
    for byte in source {
        let digit = match byte {
            b'0'..=b'9' => i128::from(byte - b'0'),
            b'a'..=b'f' => i128::from(byte - b'a' + 10),
            b'A'..=b'F' => i128::from(byte - b'A' + 10),
            _ => return None,
        };
        if digit >= i128::from(base) {
            return None;
        }
        value = value.checked_mul(i128::from(base))?.checked_add(digit)?;
    }
    Some(sign * value)
}

pub fn parse_int(raw: &[u8]) -> Option<i64> {
    let mut source = raw;
    let mut buf = Vec::with_capacity(raw.len());
    if matches!(source.first(), Some(b'+' | b'-')) {
        buf.push(source[0]);
        source = &source[1..];
    }
    if source.first() == Some(&b'_') {
        return None;
    }
    let mut base = 0;
    if source.first() == Some(&b'0') {
        match source.get(1) {
            Some(b'x') => {
                base = 16;
                source = &source[2..];
            }
            Some(b'o') => {
                base = 8;
                source = &source[2..];
            }
            Some(b'b') => {
                base = 2;
                source = &source[2..];
            }
            None => return Some(0),
            Some(_) => return None,
        }
    }
    let mut index = 0;
    while index < source.len() {
        let byte = source[index];
        index += 1;
        if byte == b'_' {
            if source.get(index) == Some(&b'_') || index == source.len() {
                return None;
            }
            continue;
        }
        buf.push(byte);
    }
    if buf.len() >= 100 {
        return None;
    }
    let value = parse_strtoll(&buf, base)?;
    if value < i64::MIN as i128 || value > i64::MAX as i128 {
        None
    } else {
        Some(value as i64)
    }
}

fn parse_nan_payload(tag: &str) -> u64 {
    if tag.is_empty() {
        return 0;
    }
    let bytes = tag.as_bytes();
    let (base, digits) = if bytes.len() >= 2 && bytes[0] == b'0' && matches!(bytes[1], b'x' | b'X')
    {
        (16u128, &bytes[2..])
    } else if bytes[0] == b'0' {
        (8u128, bytes)
    } else {
        (10u128, bytes)
    };
    if digits.is_empty() {
        return 0;
    }
    let mut val = 0u64;
    let mut overflow = false;
    for &b in digits {
        let d = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a' + 10),
            b'A'..=b'F' => u64::from(b - b'A' + 10),
            _ => return 0,
        };
        if u128::from(d) >= base {
            return 0;
        }
        if !overflow {
            match val.checked_mul(base as u64).and_then(|v| v.checked_add(d)) {
                Some(next) => val = next,
                None => {
                    val = u64::MAX;
                    overflow = true;
                }
            }
        }
    }
    val & 0x0007_ffff_ffff_ffff
}

fn parse_hex_float(unsigned: &str, negative: bool) -> Option<f64> {
    let rest = unsigned.strip_prefix("0x")?;
    let (mantissa, exp_part) = match rest.find('p') {
        Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
        None => (rest, None),
    };
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(idx) => (&mantissa[..idx], &mantissa[idx + 1..]),
        None => (mantissa, ""),
    };
    let mut digits = Vec::with_capacity(int_part.len() + frac_part.len());
    for b in int_part.bytes().chain(frac_part.bytes()) {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => return None,
        };
        digits.push(d);
    }
    if digits.is_empty() {
        return None;
    }
    let mut exp: i64 = 0;
    if let Some(ep) = exp_part {
        let (exp_neg, ep_digits) = if let Some(s) = ep.strip_prefix('-') {
            (true, s)
        } else if let Some(s) = ep.strip_prefix('+') {
            (false, s)
        } else {
            (false, ep)
        };
        if ep_digits.is_empty() || !ep_digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        for b in ep_digits.bytes() {
            exp = exp.saturating_mul(10).saturating_add(i64::from(b - b'0'));
        }
        if exp_neg {
            exp = -exp;
        }
    }
    // Find first nonzero bit to compute unbiased binary exponent.
    let mut first_nonzero_nib = None;
    for (i, &d) in digits.iter().enumerate() {
        if d != 0 {
            first_nonzero_nib = Some(i);
            break;
        }
    }
    let Some(first_idx) = first_nonzero_nib else {
        return Some(if negative { -0.0 } else { 0.0 });
    };
    let lead_zeros = digits[first_idx].leading_zeros() - 4; // 0..=3 within nibble
    let bit_pos_from_int_start = (first_idx as i64) * 4 + i64::from(lead_zeros);
    let int_bits = (int_part.len() as i64) * 4;
    let bin_exp = exp.saturating_add(int_bits - 1 - bit_pos_from_int_start);
    if bin_exp > 1023 {
        return None; // overflow -> ERANGE
    }
    if bin_exp < -1074 {
        return None;
    }
    let total_bits = (digits.len() as i64) * 4;
    if bin_exp < -1022 {
        // Subnormal range (-1074..=-1023): values >= 2^-1022 - 2^-1076 round to
        // MIN_POSITIVE without ERANGE; smaller exact subnormals also succeed.
        if bin_exp == -1023 {
            let mut all_top_54_set = true;
            for offset in 0..54i64 {
                let pos = bit_pos_from_int_start + offset;
                let bit = if pos < total_bits {
                    let nib = digits[(pos / 4) as usize];
                    let shift = 3 - (pos % 4);
                    (nib >> shift) & 1
                } else {
                    0
                };
                if bit == 0 {
                    all_top_54_set = false;
                    break;
                }
            }
            if all_top_54_set {
                return Some(if negative {
                    -f64::MIN_POSITIVE
                } else {
                    f64::MIN_POSITIVE
                });
            }
        }
        let keep = bin_exp + 1075; // 1..=52 significant bits available
        for pos in (bit_pos_from_int_start + keep)..total_bits {
            let nib = digits[(pos / 4) as usize];
            let shift = 3 - (pos % 4);
            if ((nib >> shift) & 1) != 0 {
                return None;
            }
        }
        let mut frac_bits = 0u64;
        for offset in 0..keep {
            let pos = bit_pos_from_int_start + offset;
            let bit = if pos < total_bits {
                let nib = digits[(pos / 4) as usize];
                let shift = 3 - (pos % 4);
                (nib >> shift) & 1
            } else {
                0
            };
            frac_bits = (frac_bits << 1) | u64::from(bit);
        }
        let sign_bit = if negative { 1u64 << 63 } else { 0 };
        return Some(f64::from_bits(sign_bit | frac_bits));
    }
    // Collect top 54 bits (53 significand bits + 1 guard/round bit) + sticky bit.
    let mut sig = 0u64;
    let mut sticky = false;
    for offset in 0..54i64 {
        let pos = bit_pos_from_int_start + offset;
        let bit = if pos < total_bits {
            let nib = digits[(pos / 4) as usize];
            let shift = 3 - (pos % 4);
            (nib >> shift) & 1
        } else {
            0
        };
        sig = (sig << 1) | u64::from(bit);
    }
    for pos in (bit_pos_from_int_start + 54)..total_bits {
        let nib = digits[(pos / 4) as usize];
        let shift = 3 - (pos % 4);
        if ((nib >> shift) & 1) != 0 {
            sticky = true;
            break;
        }
    }
    let mut mant = sig >> 1; // 53 bits with implicit leading 1 at bit 52
    let round_bit = (sig & 1) != 0;
    if round_bit && (sticky || (mant & 1) != 0) {
        mant += 1;
    }
    let mut final_exp = bin_exp;
    if mant >= (1u64 << 53) {
        mant >>= 1;
        final_exp += 1;
        if final_exp > 1023 {
            return None;
        }
    }
    let sign_bit = if negative { 1u64 << 63 } else { 0 };
    let exp_bits = ((final_exp + 1023) as u64) << 52;
    let frac_bits = mant & ((1u64 << 52) - 1);
    Some(f64::from_bits(sign_bit | exp_bits | frac_bits))
}

fn decimal_below_min_normal_threshold(unsigned: &str) -> bool {
    // First 100 decimal digits of 2^-1022 - 2^-1076 (which has 769 exact digits,
    // with nonzero digits beyond position 100), so any < 100-byte input compares
    // strictly and identically against this prefix.
    const THRESH_DIGITS: &[u8; 100] = b"2225073858507201259573821257020768020077017763406988739288376763306013328417497570685406341460323054";

    let (mantissa, exp_str) = match unsigned.split_once('e') {
        Some((m, e)) => (m, Some(e)),
        None => (unsigned, None),
    };
    let mut exp10: i64 = 0;
    if let Some(ep) = exp_str {
        let (exp_neg, ep_digits) = if let Some(s) = ep.strip_prefix('-') {
            (true, s)
        } else if let Some(s) = ep.strip_prefix('+') {
            (false, s)
        } else {
            (false, ep)
        };
        for b in ep_digits.bytes() {
            exp10 = exp10.saturating_mul(10).saturating_add(i64::from(b - b'0'));
        }
        if exp_neg {
            exp10 = -exp10;
        }
    }
    let mut sig = Vec::with_capacity(mantissa.len());
    let mut seen_dot = false;
    let mut started = false;
    for b in mantissa.bytes() {
        if b == b'.' {
            seen_dot = true;
        } else if b.is_ascii_digit() {
            if !started {
                if b == b'0' {
                    if seen_dot {
                        exp10 = exp10.saturating_sub(1);
                    }
                } else {
                    started = true;
                    if seen_dot {
                        exp10 = exp10.saturating_sub(1);
                    }
                    sig.push(b);
                }
            } else {
                if !seen_dot {
                    exp10 = exp10.saturating_add(1);
                }
                sig.push(b);
            }
        }
    }
    while sig.last() == Some(&b'0') {
        sig.pop();
    }
    if sig.is_empty() {
        return true;
    }
    match exp10.cmp(&-308) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => sig.as_slice() < THRESH_DIGITS.as_slice(),
    }
}

/// Parse a float and also return the underscore-free spelling used by toml_rtod_ex.
pub(crate) fn parse_float_normalized(raw: &[u8]) -> Option<(f64, Vec<u8>)> {
    let mut source = raw;
    let mut output = Vec::with_capacity(raw.len());
    if matches!(source.first(), Some(b'+' | b'-')) {
        output.push(source[0]);
        source = &source[1..];
    }
    if source.first() == Some(&b'_') {
        return None;
    }
    if let Some(dot) = source.iter().position(|byte| *byte == b'.') {
        if dot == 0
            || !source[dot - 1].is_ascii_digit()
            || !source.get(dot + 1).is_some_and(u8::is_ascii_digit)
        {
            return None;
        }
    }
    if source.first() == Some(&b'0')
        && source
            .get(1)
            .is_some_and(|byte| !matches!(byte, b'e' | b'E' | b'.'))
    {
        return None;
    }
    let mut index = 0;
    while index < source.len() {
        let byte = source[index];
        index += 1;
        if byte == b'_' {
            if source.get(index) == Some(&b'_') || index == source.len() {
                return None;
            }
            continue;
        }
        output.push(byte);
    }
    if output.len() >= 100 {
        return None;
    }
    if output.is_empty() {
        return Some((0.0, output));
    }
    let mut trimmed = output.as_slice();
    while let Some(&first) = trimmed.first() {
        if is_c_space(first) {
            trimmed = &trimmed[1..];
        } else {
            break;
        }
    }
    if trimmed.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(trimmed).ok()?;
    let lowercase = text.to_ascii_lowercase();
    let (negative, unsigned) = if let Some(rest) = lowercase.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = lowercase.strip_prefix('+') {
        (false, rest)
    } else {
        (false, lowercase.as_str())
    };
    let value = if matches!(unsigned, "inf" | "infinity") {
        if negative {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        }
    } else if unsigned == "nan" {
        if negative { -f64::NAN } else { f64::NAN }
    } else if let Some(inner) = unsigned
        .strip_prefix("nan(")
        .and_then(|s| s.strip_suffix(')'))
    {
        if !inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return None;
        }
        let payload = parse_nan_payload(inner);
        let sign_bit = if negative { 1u64 << 63 } else { 0 };
        f64::from_bits(sign_bit | 0x7ff8_0000_0000_0000 | payload)
    } else if unsigned.starts_with("0x") {
        parse_hex_float(unsigned, negative)?
    } else {
        let parsed = text.parse::<f64>().ok()?;
        let mantissa = text.split(['e', 'E']).next().unwrap_or(text);
        let nonzero_mantissa = mantissa.bytes().any(|byte| matches!(byte, b'1'..=b'9'));
        if !parsed.is_finite()
            || (parsed == 0.0 && nonzero_mantissa)
            || (parsed != 0.0 && parsed.abs() < f64::MIN_POSITIVE)
            || (parsed.abs() == f64::MIN_POSITIVE && decimal_below_min_normal_threshold(unsigned))
        {
            return None;
        }
        parsed
    };
    Some((value, output))
}

pub fn parse_float(raw: &[u8]) -> Option<f64> {
    parse_float_normalized(raw).map(|value| value.0)
}

pub fn parse_string(raw: &[u8]) -> Option<Vec<u8>> {
    let quote = *raw.first()?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let triple = raw.get(1) == Some(&quote) && raw.get(2) == Some(&quote);
    let (mut start, end) = if triple {
        if raw.len() < 6 || raw[raw.len() - 3..] != [quote, quote, quote] {
            return None;
        }
        (3, raw.len() - 3)
    } else {
        if raw.len() < 2 || raw[raw.len() - 1] != quote {
            return None;
        }
        (1, raw.len() - 1)
    };
    if triple {
        if raw.get(start) == Some(&b'\n') {
            start += 1;
        } else if raw.get(start) == Some(&b'\r') && raw.get(start + 1) == Some(&b'\n') {
            start += 2;
        }
    }
    let decoded = normalize_string(&raw[start..end], quote == b'"', triple)?;
    let end = decoded
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(decoded.len());
    Some(decoded[..end].to_vec())
}

pub(crate) fn normalize_string(source: &[u8], basic: bool, multiline: bool) -> Option<Vec<u8>> {
    normalize_string_err(source, basic, multiline).ok()
}

pub(crate) fn normalize_string_err(
    source: &[u8],
    basic: bool,
    multiline: bool,
) -> Result<Vec<u8>, String> {
    let mut output = Vec::with_capacity(source.len());
    let mut cursor = 0;
    while cursor < source.len() {
        let byte = source[cursor];
        cursor += 1;
        if !basic || byte != b'\\' {
            if (byte <= 8 || (10..=31).contains(&byte) || byte == 127)
                && !(multiline && matches!(byte, b'\r' | b'\n'))
            {
                return Err(format!("invalid char U+{byte:04x}"));
            }
            output.push(byte);
            continue;
        }
        if cursor >= source.len() {
            return Err("last backslash is invalid".into());
        }
        if multiline {
            let mut lookahead = cursor;
            while matches!(source.get(lookahead), Some(b' ' | b'\t' | b'\r')) {
                lookahead += 1;
            }
            if source.get(lookahead) == Some(&b'\n') {
                while matches!(source.get(cursor), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                    cursor += 1;
                }
                continue;
            }
        }
        let escaped = source[cursor];
        cursor += 1;
        match escaped {
            b'u' | b'U' => {
                let digits = if escaped == b'u' { 4 } else { 8 };
                let mut code = 0i64;
                for _ in 0..digits {
                    let Some(&digit) = source.get(cursor) else {
                        return Err(format!("\\{} expects {digits} hex chars", escaped as char));
                    };
                    cursor += 1;
                    let value = match digit {
                        b'0'..=b'9' => digit - b'0',
                        b'A'..=b'F' => digit - b'A' + 10,
                        _ => return Err("invalid hex chars for \\u or \\U".into()),
                    };
                    code = code * 16 + value as i64;
                }
                let encoded =
                    ucs_to_utf8(code).ok_or_else(|| "illegal ucs code in \\u or \\U".to_owned())?;
                output.extend_from_slice(&encoded);
            }
            b'b' => output.push(8),
            b't' => output.push(9),
            b'n' => output.push(10),
            b'f' => output.push(12),
            b'r' => output.push(13),
            b'"' => output.push(b'"'),
            b'\\' => output.push(b'\\'),
            _ => return Err(format!("illegal escape char \\{}", escaped as char)),
        }
    }
    Ok(output)
}

pub fn parse_timestamp(raw: &[u8]) -> Option<Timestamp> {
    let mut result = Timestamp::default();
    let mut cursor = 0;
    let mut must_parse_time = false;
    if scan_date(raw).is_some() {
        result.year = scan_digits(raw, 4);
        result.month = scan_digits(&raw[5..], 2);
        result.day = scan_digits(&raw[8..], 2);
        cursor = 10;
        if cursor < raw.len() {
            if !matches!(raw[cursor], b'T' | b't' | b' ') {
                return None;
            }
            must_parse_time = true;
            cursor += 1;
        }
    }
    if scan_time(&raw[cursor..]).is_some() {
        result.hour = scan_digits(&raw[cursor..], 2);
        result.minute = scan_digits(&raw[cursor + 3..], 2);
        result.second = scan_digits(&raw[cursor + 6..], 2);
        cursor += 8;
        if raw.get(cursor) == Some(&b'.') {
            cursor += 1;
            let mut millisec = 0;
            let mut unit = 100;
            while let Some(digit @ b'0'..=b'9') = raw.get(cursor).copied() {
                millisec += (digit - b'0') as i32 * unit;
                unit /= 10;
                cursor += 1;
            }
            result.millisecond = Some(millisec);
        }
        if cursor < raw.len() {
            match raw[cursor] {
                b'Z' | b'z' => {
                    result.offset = Some("Z".into());
                    cursor += 1;
                }
                b'+' | b'-' => {
                    let sign = raw[cursor] as char;
                    cursor += 1;
                    if raw
                        .get(cursor..cursor + 2)
                        .is_none_or(|digits| !digits.iter().all(u8::is_ascii_digit))
                    {
                        return None;
                    }
                    let hours = std::str::from_utf8(&raw[cursor..cursor + 2])
                        .ok()?
                        .to_owned();
                    cursor += 2;
                    let mut minutes = None;
                    if raw.get(cursor) == Some(&b':') {
                        cursor += 1;
                        if raw
                            .get(cursor..cursor + 2)
                            .is_none_or(|digits| !digits.iter().all(u8::is_ascii_digit))
                        {
                            return None;
                        }
                        minutes = Some(std::str::from_utf8(&raw[cursor..cursor + 2]).ok()?);
                        cursor += 2;
                    }
                    result.offset = Some(format!(
                        "{sign}{hours}{}",
                        minutes.map_or(String::new(), |value| format!(":{value}"))
                    ));
                }
                _ => return None,
            }
        }
    }
    if cursor != raw.len() || (must_parse_time && result.hour.is_none()) {
        return None;
    }
    Some(result)
}

fn scan_digits(input: &[u8], count: usize) -> Option<i32> {
    if input.len() < count || !input[..count].iter().all(u8::is_ascii_digit) {
        return None;
    }
    input[..count]
        .iter()
        .try_fold(0, |value, digit| Some(value * 10 + (digit - b'0') as i32))
}
pub(crate) fn scan_date(input: &[u8]) -> Option<()> {
    if scan_digits(input, 4).is_some()
        && input.get(4) == Some(&b'-')
        && scan_digits(&input[5..], 2).is_some()
        && input.get(7) == Some(&b'-')
        && scan_digits(&input[8..], 2).is_some()
    {
        Some(())
    } else {
        None
    }
}
pub(crate) fn scan_time(input: &[u8]) -> Option<()> {
    if scan_digits(input, 2).is_some()
        && input.get(2) == Some(&b':')
        && scan_digits(&input[3..], 2).is_some()
        && input.get(5) == Some(&b':')
        && scan_digits(&input[6..], 2).is_some()
    {
        Some(())
    } else {
        None
    }
}

pub(crate) fn scalar_type(raw: &[u8]) -> ScalarType {
    if matches!(raw.first(), Some(b'\'' | b'"')) {
        return ScalarType::String;
    }
    if parse_bool(raw).is_some() {
        return ScalarType::Boolean;
    }
    if parse_int(raw).is_some() {
        return ScalarType::Integer;
    }
    if parse_float_normalized(raw).is_some() {
        return ScalarType::Float;
    }
    if let Some(timestamp) = parse_timestamp(raw) {
        return match (timestamp.year, timestamp.hour) {
            (Some(_), Some(_)) => ScalarType::Timestamp,
            (Some(_), _) => ScalarType::Date,
            _ => ScalarType::Time,
        };
    }
    ScalarType::Unknown
}

/// Decode one historical UTF-8 sequence of 1 through 6 bytes.
pub fn utf8_to_ucs(input: &[u8]) -> Option<(i64, usize)> {
    let first = *input.first()?;
    let (length, mut code) = match first {
        0x00..=0x7f => (1, first as i64),
        0xc0..=0xdf => (2, (first & 0x1f) as i64),
        0xe0..=0xef => (3, (first & 0x0f) as i64),
        0xf0..=0xf7 => (4, (first & 0x07) as i64),
        0xf8..=0xfb => (5, (first & 0x03) as i64),
        0xfc..=0xfd => (6, (first & 0x01) as i64),
        _ => return None,
    };
    if input.len() < length {
        return None;
    }
    for byte in &input[1..length] {
        if byte >> 6 != 2 {
            return None;
        }
        code = (code << 6) | (byte & 0x3f) as i64;
    }
    Some((code, length))
}

/// Encode a UCS value using upstream's historical 1–6 byte UTF-8 rules.
pub fn ucs_to_utf8(code: i64) -> Option<Vec<u8>> {
    if code < 0
        || (0xd800..=0xdfff).contains(&code)
        || (0xfffe..=0xffff).contains(&code)
        || code > 0x7fffffff
    {
        return None;
    }
    let (length, mut first) = match code {
        0..=0x7f => (1, 0),
        0x80..=0x7ff => (2, 0xc0),
        0x800..=0xffff => (3, 0xe0),
        0x10000..=0x1fffff => (4, 0xf0),
        0x200000..=0x3ffffff => (5, 0xf8),
        _ => (6, 0xfc),
    };
    if length == 1 {
        return Some(vec![code as u8]);
    }
    let mut output = vec![0u8; length];
    let mut remaining = code;
    for index in (1..length).rev() {
        output[index] = 0x80 | (remaining & 0x3f) as u8;
        remaining >>= 6;
    }
    first |= remaining as u8;
    output[0] = first;
    Some(output)
}
