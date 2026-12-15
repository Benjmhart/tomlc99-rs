#![forbid(unsafe_code)]

mod common;
use common::compare;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }
}

fn scalar(rng: &mut Rng) -> String {
    match rng.below(12) {
        0 => "true".into(),
        1 => "false".into(),
        2 => format!("{}", rng.next() as i64),
        3 => format!("0x{:X}", rng.next()),
        4 => format!("0o{:o}", rng.next()),
        5 => format!("0b{:b}", rng.next() & 0xffff),
        6 => format!("{}.{:03}", rng.below(10000), rng.below(1000)),
        7 => format!(
            "{}e{}{}",
            rng.below(1000),
            if rng.below(2) == 0 { "+" } else { "-" },
            rng.below(350)
        ),
        8 => ["inf", "+inf", "-inf", "nan", "-NaN"][rng.below(5)].into(),
        9 => [
            "1979-05-27",
            "07:32:00.123",
            "1979-05-27T07:32:00Z",
            "1979-05-27 07:32:00-07:30",
        ][rng.below(4)]
        .into(),
        10 => format!("\"text_{}\\n\\u20AC\"", rng.below(100)),
        _ => format!("'literal_{}\\n'", rng.below(100)),
    }
}

fn value(rng: &mut Rng, depth: usize) -> String {
    if depth == 0 || rng.below(3) > 0 {
        return scalar(rng);
    }
    if rng.below(2) == 0 {
        let items: Vec<String> = (0..rng.below(5)).map(|_| value(rng, depth - 1)).collect();
        format!("[{}]", items.join(","))
    } else {
        let items: Vec<String> = (0..rng.below(4))
            .map(|index| format!("k{index}={}", value(rng, depth - 1)))
            .collect();
        format!("{{{}}}", items.join(","))
    }
}

fn document(rng: &mut Rng) -> String {
    let mut output = String::new();
    for index in 0..rng.below(5) {
        output.push_str(&format!("root{index}={}\n", value(rng, 2)));
    }
    for index in 0..rng.below(4) {
        if rng.below(3) == 0 {
            output.push_str("[[products]]\n");
        } else {
            output.push_str(&format!("[table{index}.nested]\n"));
        }
        for item in 0..rng.below(5) {
            output.push_str(&format!("key{item}={}\n", value(rng, 2)));
        }
        output.push_str(&format!("dotted.value=\"{index}\"\n"));
    }
    output
}

fn mutate(rng: &mut Rng, input: &str) -> String {
    let mut chars: Vec<char> = input.chars().collect();
    if chars.is_empty() {
        return "x".into();
    }
    let alphabet = "[]{}.,=\\\"'#_+-\n abcdef0129";
    let index = rng.below(chars.len());
    match rng.below(4) {
        0 => {
            chars.remove(index);
        }
        1 => {
            let byte = alphabet
                .chars()
                .nth(rng.below(alphabet.chars().count()))
                .unwrap();
            chars.insert(index, byte);
        }
        2 => {
            chars[index] = alphabet
                .chars()
                .nth(rng.below(alphabet.chars().count()))
                .unwrap()
        }
        _ => chars.truncate(index),
    }
    chars.into_iter().collect()
}

#[test]
fn property_generated_documents_match_c() {
    let mut rng = Rng(0xc150_1719_62ce);
    let inputs: Vec<Vec<u8>> = (0..400).map(|_| document(&mut rng).into_bytes()).collect();
    compare(&inputs);
}

#[test]
fn fuzz_style_document_mutations_match_c() {
    let mut rng = Rng(0x5eed_62ce_93c0);
    let inputs: Vec<Vec<u8>> = (0..700)
        .map(|_| {
            let generated = document(&mut rng);
            mutate(&mut rng, &generated).into_bytes()
        })
        .collect();
    compare(&inputs);
}

#[test]
fn property_scalar_spellings_and_extreme_exponents() {
    let mut rng = Rng(0xf10a_762ce);
    let mut inputs = Vec::new();
    for _ in 0..500 {
        let raw = match rng.below(8) {
            0 => format!("1e-{}", rng.below(400)),
            1 => format!("1e+{}", rng.below(400)),
            2 => format!("{}.{:010}e-{}", rng.below(100), rng.next(), rng.below(400)),
            3 => format!("0x{:X}", rng.next()),
            4 => format!("{}_{}", rng.below(1000), rng.below(1000)),
            5 => scalar(&mut rng),
            6 => {
                let scalar = scalar(&mut rng);
                mutate(&mut rng, &scalar)
            }
            _ => format!(
                "{}{}",
                if rng.below(2) == 0 { "+" } else { "-" },
                rng.next()
            ),
        };
        inputs.push(format!("x={raw}\n").into_bytes());
    }
    compare(&inputs);
}

#[test]
fn arbitrary_single_byte_literal_strings_match_c() {
    let inputs: Vec<Vec<u8>> = (1u8..=255)
        .filter(|byte| !matches!(*byte, b'\'' | b'\n' | b'\r'))
        .map(|byte| vec![b'a', b'=', b'\'', byte, b'\'', b'\n'])
        .collect();
    compare(&inputs);
}
