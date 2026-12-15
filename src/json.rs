use crate::scalar::parse_float_normalized;
use crate::{Array, ArrayItem, Document, RawValue, Table, Timestamp, TimestampKind};

impl Document {
    /// Emit the typed JSON representation used by upstream `toml_json` and
    /// toml-test. The byte-oriented form preserves non-UTF-8 upstream strings.
    pub fn to_toml_test_json(&self) -> Vec<u8> {
        let mut output = Vec::new();
        write_table(&self.root, &mut output);
        output
    }
}

fn write_table(table: &Table, output: &mut Vec<u8>) {
    output.push(b'{');
    for (index, key) in table.keys().enumerate() {
        if index > 0 {
            output.push(b',');
        }
        output.push(b'"');
        write_escaped(key, output);
        output.extend_from_slice(b"\":");
        match table.get_bytes(key).expect("table keys resolve") {
            crate::Node::Value(value) => write_raw(value, output),
            crate::Node::Array(array) => write_array(array, output),
            crate::Node::Table(table) => write_table(table, output),
        }
    }
    output.push(b'}');
}

fn write_array(array: &Array, output: &mut Vec<u8>) {
    output.push(b'[');
    for (index, item) in array.items.iter().enumerate() {
        if index > 0 {
            output.push(b',');
        }
        match item {
            ArrayItem::Value(value) => write_raw(value, output),
            ArrayItem::Array(array) => write_array(array, output),
            ArrayItem::Table(table) => write_table(table, output),
        }
    }
    output.push(b']');
}

fn write_raw(value: &RawValue, output: &mut Vec<u8>) {
    if let Some(string) = value.to_string_bytes() {
        output.extend_from_slice(b"{\"type\":\"string\",\"value\":\"");
        write_escaped(&string, output);
        output.extend_from_slice(b"\"}");
    } else if let Some(integer) = value.to_int() {
        output.extend_from_slice(
            format!("{{\"type\":\"integer\",\"value\":\"{integer}\"}}").as_bytes(),
        );
    } else if let Some(boolean) = value.to_bool() {
        output
            .extend_from_slice(format!("{{\"type\":\"bool\",\"value\":\"{boolean}\"}}").as_bytes());
    } else if let Some((_, normalized)) = parse_float_normalized(value.raw()) {
        output.extend_from_slice(b"{\"type\":\"float\",\"value\":\"");
        output.extend_from_slice(&normalized);
        output.extend_from_slice(b"\"}");
    } else if let Some(timestamp) = value.to_timestamp() {
        write_timestamp(&timestamp, output);
    } else {
        output.extend_from_slice(b"null");
    }
}

fn write_timestamp(timestamp: &Timestamp, output: &mut Vec<u8>) {
    let milliseconds = timestamp
        .millisecond
        .map_or(String::new(), |value| format!(".{value:03}"));
    match timestamp.kind() {
        TimestampKind::DateTime | TimestampKind::DateTimeLocal => {
            let kind = if timestamp.offset.is_some() {
                "datetime"
            } else {
                "datetime-local"
            };
            output.extend_from_slice(
                format!(
                    "{{\"type\":\"{kind}\",\"value\":\"{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{}\"}}",
                    timestamp.year.unwrap(),
                    timestamp.month.unwrap(),
                    timestamp.day.unwrap(),
                    timestamp.hour.unwrap(),
                    timestamp.minute.unwrap(),
                    timestamp.second.unwrap(),
                    milliseconds,
                    timestamp.offset.as_deref().unwrap_or(""),
                )
                .as_bytes(),
            );
        }
        TimestampKind::DateLocal => output.extend_from_slice(
            format!(
                "{{\"type\":\"date-local\",\"value\":\"{:04}-{:02}-{:02}\"}}",
                timestamp.year.unwrap(),
                timestamp.month.unwrap(),
                timestamp.day.unwrap(),
            )
            .as_bytes(),
        ),
        TimestampKind::TimeLocal => output.extend_from_slice(
            format!(
                "{{\"type\":\"time-local\",\"value\":\"{:02}:{:02}:{:02}{}\"}}",
                timestamp.hour.unwrap_or(0),
                timestamp.minute.unwrap_or(0),
                timestamp.second.unwrap_or(0),
                milliseconds,
            )
            .as_bytes(),
        ),
    }
}

fn write_escaped(input: &[u8], output: &mut Vec<u8>) {
    let end = input
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(input.len());
    for byte in &input[..end] {
        match byte {
            8 => output.extend_from_slice(b"\\b"),
            9 => output.extend_from_slice(b"\\t"),
            10 => output.extend_from_slice(b"\\n"),
            12 => output.extend_from_slice(b"\\f"),
            13 => output.extend_from_slice(b"\\r"),
            b'"' => output.extend_from_slice(b"\\\""),
            b'\\' => output.extend_from_slice(b"\\\\"),
            _ => output.push(*byte),
        }
    }
}
