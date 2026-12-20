//! Differential fuzz target: feed arbitrary bytes to both the safe Rust port
//! and the pinned C reference (the same hex-framed subprocess oracle used by
//! `tests/`) and assert that parse success and the recursive typed JSON
//! representation agree.

#![no_main]

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Mutex, OnceLock};

struct Oracle {
    stdin: ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
    _child: Child,
}

impl Oracle {
    fn start(root: &Path) -> Self {
        let binary = root.join("target/c-oracle");
        let mut child = Command::new(binary)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start C oracle");
        let stdin = child.stdin.take().expect("oracle stdin");
        let stdout = BufReader::new(child.stdout.take().expect("oracle stdout"));
        Oracle {
            stdin,
            stdout,
            _child: child,
        }
    }

    fn query(&mut self, hex_line: &str) -> String {
        writeln!(self.stdin, "{hex_line}").expect("write to C oracle");
        self.stdin.flush().expect("flush C oracle");
        let mut line = String::new();
        let read = self.stdout.read_line(&mut line).expect("read from C oracle");
        assert_ne!(read, 0, "C oracle exited unexpectedly for {hex_line}");
        line.trim_end_matches(['\n', '\r']).to_owned()
    }
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_owned();
    }
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 15) as usize] as char);
    }
    output
}

fn run_rust(input: &[u8]) -> String {
    match tomlc99_rs::parse_bytes(input) {
        Ok(document) => format!("O {}", hex(&document.to_toml_test_json())),
        Err(error) => format!("E {}", error.line),
    }
}

fn oracle() -> &'static Mutex<Oracle> {
    static ORACLE: OnceLock<Mutex<Oracle>> = OnceLock::new();
    ORACLE.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("fuzz crate has a parent");
        let status = Command::new("make")
            .args(["-C"])
            .arg(root)
            .args(["-j", "2", "target/c-oracle"])
            .status()
            .expect("run make for the C oracle");
        assert!(status.success(), "failed to build the C oracle");
        Mutex::new(Oracle::start(root))
    })
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let input = data;
    let mut oracle = oracle().lock().expect("oracle lock");
    let expected = oracle.query(&hex(input));
    let actual = run_rust(input);
    assert_eq!(
        actual,
        expected,
        "input={}",
        String::from_utf8_lossy(input)
    );
});
