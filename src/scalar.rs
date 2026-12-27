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
    let text = std::str::from_utf8(&output).ok()?;
    let lowercase = text.to_ascii_lowercase();
    let unsigned = lowercase.strip_prefix(['+', '-']).unwrap_or(&lowercase);
    let special = matches!(unsigned, "inf" | "infinity" | "nan");
    let value = if special {
        if unsigned == "nan" {
            if lowercase.starts_with('-') {
                -f64::NAN
            } else {
                f64::NAN
            }
        } else if lowercase.starts_with('-') {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        }
    } else {
        let parsed = text.parse::<f64>().ok()?;
        let mantissa = text.split(['e', 'E']).next().unwrap_or(text);
        let nonzero_mantissa = mantissa.bytes().any(|byte| matches!(byte, b'1'..=b'9'));
        if !parsed.is_finite()
            || (parsed == 0.0 && nonzero_mantissa)
            || (parsed != 0.0 && parsed.abs() < f64::MIN_POSITIVE)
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
