#![forbid(unsafe_code)]
use std::hint::black_box;
use std::time::Instant;
use tomlc99_rs::{Array, ArrayItem, Document, Node, RawValue, Table};

fn convert_raw(value: &RawValue, checksum: &mut u64) {
    if let Some(string) = value.to_string_bytes() {
        *checksum += string.len() as u64;
    } else if let Some(integer) = value.to_int() {
        *checksum = checksum.wrapping_add(integer as u64);
    } else if let Some(boolean) = value.to_bool() {
        *checksum += u64::from(boolean);
    } else if let Some(float) = value.to_float() {
        *checksum = checksum.wrapping_add(float.to_bits());
    } else if let Some(timestamp) = value.to_timestamp() {
        if let (Some(year), Some(month), Some(day)) =
            (timestamp.year, timestamp.month, timestamp.day)
        {
            *checksum += (year + month + day) as u64;
        }
        if let (Some(hour), Some(minute), Some(second)) =
            (timestamp.hour, timestamp.minute, timestamp.second)
        {
            *checksum += (hour + minute + second) as u64;
        }
        if let Some(millisecond) = timestamp.millisecond {
            *checksum += millisecond as u64;
        }
    }
}
fn convert_table(table: &Table, checksum: &mut u64) {
    for key in table.keys() {
        match table.get_bytes(key).unwrap() {
            Node::Value(value) => convert_raw(value, checksum),
            Node::Array(array) => convert_array(array, checksum),
            Node::Table(table) => convert_table(table, checksum),
        }
    }
}
fn convert_array(array: &Array, checksum: &mut u64) {
    for item in array.items() {
        match item {
            ArrayItem::Value(value) => convert_raw(value, checksum),
            ArrayItem::Array(array) => convert_array(array, checksum),
            ArrayItem::Table(table) => convert_table(table, checksum),
        }
    }
}
fn run(name: &str, input: &[u8], iterations: usize, samples: usize, convert: bool) {
    for _ in 0..samples {
        let start = Instant::now();
        let mut checksum = 0u64;
        for _ in 0..iterations {
            let document = Document::parse_bytes(input).unwrap();
            let root = document.root();
            checksum += (root.value_count() + root.array_count() + root.table_count()) as u64;
            if convert {
                convert_table(root, &mut checksum);
            }
            black_box(&document);
        }
        println!(
            "rust,{name},{:.9},{iterations},{checksum}",
            start.elapsed().as_secs_f64()
        );
    }
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        std::process::exit(2);
    }
    let input = std::fs::read(&args[1]).unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let samples: usize = args[3].parse().unwrap();
    assert!(iterations > 0 && samples > 0);
    run("parse", &input, iterations, samples, false);
    run("convert", &input, iterations, samples, true);
}
