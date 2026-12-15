#![forbid(unsafe_code)]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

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

fn oracle() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        assert!(
            Command::new("make")
                .args(["-j", "2", "target/c-oracle"])
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
        root.join("target/c-oracle")
    })
}

pub fn run_c(inputs: &[Vec<u8>]) -> Vec<String> {
    let mut payload = Vec::new();
    for input in inputs {
        payload.extend_from_slice(hex(input).as_bytes());
        payload.push(b'\n');
    }
    let mut child = Command::new(oracle())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&payload));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    assert!(output.status.success(), "oracle failed: {output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<String> = stdout.lines().map(str::to_owned).collect();
    assert_eq!(lines.len(), inputs.len());
    lines
}

pub fn run_rust(input: &[u8]) -> String {
    match tomlc99_rs::parse_bytes(input) {
        Ok(document) => format!("O {}", hex(&document.to_toml_test_json())),
        Err(error) => format!("E {}", error.line),
    }
}

pub fn compare(inputs: &[Vec<u8>]) {
    let expected = run_c(inputs);
    let mut failures = Vec::new();
    for (input, expected) in inputs.iter().zip(expected) {
        let actual = run_rust(input);
        if actual != expected {
            failures.push(format!(
                "input={}\nC={expected}\nRust={actual}",
                String::from_utf8_lossy(input)
            ));
            if failures.len() == 5 {
                break;
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}
