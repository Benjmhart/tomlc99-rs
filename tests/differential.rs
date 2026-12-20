#![forbid(unsafe_code)]

mod common;
use common::compare;

#[test]
fn differential_all_bundled_stdex_documents() {
    let mut inputs = Vec::new();
    for entry in std::fs::read_dir("upstream/stdex").unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|value| value.to_str()) == Some("toml") {
            inputs.push(std::fs::read(path).unwrap());
        }
    }
    compare(&inputs);
}

#[test]
fn differential_curated_toml_and_malformed_inputs() {
    let cases: &[&[u8]] = &[
        b"", b"# comment\n", b"a = 1\n", b"a=0xdeadBEEF\n", b"a=0o755\n", b"a=0b1010\n",
        b"a = 1_000_000\n", b"a = 01\n", b"a = 9223372036854775808\n", b"a = +1.5\n",
        b"a = 1e2\n", b"a = inf\n", b"a = -NaN\n", b"a = 1e999\n", b"a = true\n", b"a = false\n",
        b"a = 'literal\\n'\n", b"a = \"hello\\nworld\"\n", b"a = \"\\u20AC\"\n",
        b"a = \"\\uabcd\"\n", b"a = \"\\uD800\"\n", b"a = \"unterminated\n",
        b"a = '''\nmultiline\n'''\n", b"a = \"\"\"\nhello\\nworld\"\"\"\n",
        b"a = 1979-05-27\n", b"a = 07:32:00\n", b"a = 1979-05-27T07:32:00.123Z\n",
        b"a = 1979-05-27 07:32:00+05:30\n", b"a = 1979-05-27T99:99:99Z\n",
        b"a = []\n", b"a = [1,2,3,]\n", b"a = [1,\"mixed\",[2],{x=3}]\n",
        b"a = { x = 1, y = { z = 2 } }\n", b"a = { x = 1, }\n", b"a = {x=1\n}\n",
        b"physical.color = \"orange\"\nphysical.shape = \"round\"\n",
        b"[a.b.c]\nx=1\n[a.b]\ny=2\n", b"[a]\nx=1\n[a]\n", b"a=1\na=2\n",
        b"[[products]]\nname=\"Hammer\"\n[[products]]\nname=\"Nail\"\n[products.details]\ncolor=\"gray\"\n",
        b"fruits=[]\n[[fruits]]\n", b"[fruit.physical]\ncolor=\"red\"\n[[fruit]]\nname=\"apple\"\n",
        b"a = \xff\n", b"a = '\xff'\n", b"a = '\x01'\n", b"a = \"\x01\"\n",
        b"a=1\0a=2\n", b"a = [1\n", b"a = {x=1\n", b"[a.b.c\nx=1\n",
    ];
    let inputs: Vec<Vec<u8>> = cases.iter().map(|case| case.to_vec()).collect();
    compare(&inputs);
}

#[test]
fn differential_extra_upstream_documents() {
    let inputs: Vec<Vec<u8>> = [
        "upstream/test1/extra/array_of_tables.toml",
        "upstream/test1/extra/inline_array.toml",
        "upstream/test1/extra/inline_table.toml",
        "upstream/sample.toml",
    ]
    .iter()
    .map(|path| std::fs::read(path).unwrap())
    .collect();
    compare(&inputs);
}

#[test]
fn differential_integer_and_float_edges_match_c() {
    // Differential fuzzing found that the Rust port parsed a lone `-`/`+`
    // value as integer 0, while tomlc99's toml_rtoi rejects it (null).
    let cases: &[&[u8]] = &[
        b"a = -\n",
        b"a = +\n",
        b"a = -0\n",
        b"a = 0x\n",
        b"a = 0o\n",
        b"a = 0b\n",
        b"a = -0x\n",
        b"a = _\n",
        b"a = --0\n",
        b"a = +-0\n",
        b"a = 0x+1\n",
        b"a = 0x-1\n",
        b"a = 0b+1\n",
        b"a = 0o+7\n",
        b"a = 0x0x1\n",
        b"a = 0x-0x1\n",
        b"a = 0x0x\n",
        b"f = 0e6\n",
        b"f = 0e-999\n",
        b"f = 0.0e5\n",
        b"f = 1e-999\n",
        b"f = 1e-320\n",
        b"f = 1_999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999_0\n",
        b"a = [1]\n[a.j]\n",
        b"a = [[1]]\n[a.j]\n",
        b"a = [[{x=1}]]\n[a.j]\ny=0\n",
    ];
    let inputs: Vec<Vec<u8>> = cases.iter().map(|case| case.to_vec()).collect();
    compare(&inputs);
}
