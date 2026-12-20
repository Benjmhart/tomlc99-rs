#![forbid(unsafe_code)]

use tomlc99_rs::{ArrayKind, Node, ScalarType, parse};

#[test]
fn readme_server_example() {
    let document =
        parse("[server]\nhost = \"www.example.com\"\nport = [ 8080, 8181, 8282 ]\n").unwrap();
    let Some(Node::Table(server)) = document.get("server") else {
        panic!("missing server")
    };
    let Some(Node::Value(host)) = server.get("host") else {
        panic!("missing host")
    };
    assert_eq!(host.to_string().as_deref(), Some("www.example.com"));
    let Some(Node::Array(ports)) = server.get("port") else {
        panic!("missing port")
    };
    assert_eq!(ports.len(), 3);
    assert_eq!(ports.kind(), ArrayKind::Values);
    assert_eq!(ports.scalar_type(), Some(ScalarType::Integer));
    let values: Vec<i64> = ports
        .items()
        .iter()
        .map(|item| match item {
            tomlc99_rs::ArrayItem::Value(value) => value.to_int().unwrap(),
            _ => panic!("not scalar"),
        })
        .collect();
    assert_eq!(values, [8080, 8181, 8282]);
    assert_eq!(document.to_toml_test_json(), br#"{"server":{"host":{"type":"string","value":"www.example.com"},"port":[{"type":"integer","value":"8080"},{"type":"integer","value":"8181"},{"type":"integer","value":"8282"}]}}"#);
}

#[test]
fn dotted_keys_and_implicit_tables() {
    let document = parse("physical.color = \"orange\"\nphysical.shape = \"round\"\n[a.b.c]\nvalue = 1\n[a.b]\nother = 2\n").unwrap();
    let Some(Node::Value(color)) = document.root().get_path(&["physical", "color"]) else {
        panic!()
    };
    assert_eq!(color.to_string().as_deref(), Some("orange"));
    let Some(Node::Table(b)) = document.root().get_path(&["a", "b"]) else {
        panic!()
    };
    assert!(!b.is_implicit());
    let Some(Node::Table(c)) = b.get("c") else {
        panic!()
    };
    assert!(!c.is_implicit());
    assert!(b.get("value").is_none());
}

#[test]
fn inline_tables_are_readonly_and_nested_values_work() {
    let document =
        parse("point = { x = 1, y = { z = 2 } }\nmixed = [1, \"two\", [3], { four = 4 },]\n")
            .unwrap();
    let Some(Node::Table(point)) = document.get("point") else {
        panic!()
    };
    assert!(point.is_readonly());
    let Some(Node::Value(z)) = point.get_path(&["y", "z"]) else {
        panic!()
    };
    assert_eq!(z.to_int(), Some(2));
    let Some(Node::Array(mixed)) = document.get("mixed") else {
        panic!()
    };
    assert_eq!(mixed.kind(), ArrayKind::Mixed);
    assert_eq!(mixed.scalar_type(), None);
    assert_eq!(mixed.len(), 4);
}

#[test]
fn arrays_of_tables_and_nested_selection() {
    let document = parse("[[products]]\nname = \"Hammer\"\n[[products]]\nname = \"Nail\"\n[products.details]\ncolor = \"gray\"\n").unwrap();
    let Some(Node::Array(products)) = document.get("products") else {
        panic!()
    };
    assert_eq!(products.kind(), ArrayKind::Tables);
    assert_eq!(products.len(), 2);
    let Some(Node::Table(details)) = document.root().get_path(&["products", "details"]) else {
        // get_path intentionally only traverses tables, not implicit array indexing.
        let Some(Node::Table(last)) = products.get(1) else {
            panic!()
        };
        assert!(last.get("details").is_some());
        return;
    };
    assert!(details.get("color").is_some());
}

#[test]
fn duplicate_and_readonly_errors_are_reported_with_lines() {
    assert_eq!(parse("a = 1\na = 2\n").unwrap_err().line, 2);
    assert_eq!(parse("a = { b = 1 }\na.c = 2\n").unwrap_err().line, 2);
    assert_eq!(parse("[a]\nb = 1\n[a]\n").unwrap_err().line, 3);
    let internal = parse("a = [1\n").unwrap_err();
    assert_eq!(internal.line, 0);
    assert_eq!(internal.message, "internal error");
    // Selecting a sub-table under a value/array array also hits tomlc99's
    // e_internal path, so the line is zero here too.
    let internal = parse("a = [1]\n[a.j]\n").unwrap_err();
    assert_eq!(internal.line, 0);
    assert_eq!(internal.message, "internal error");
}

#[test]
fn all_bundled_stdex_documents_match_success_and_error_expectations() {
    let mut count = 0;
    for entry in std::fs::read_dir("upstream/stdex").unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|value| value.to_str()) != Some("toml") {
            continue;
        }
        let input = std::fs::read(&path).unwrap();
        let expected = std::fs::read_to_string(path.with_extension("toml.res")).unwrap();
        let result = tomlc99_rs::parse_bytes(&input);
        if expected.starts_with("ERROR:") {
            match result {
                Err(error) => assert_eq!(
                    format!("ERROR: {error}"),
                    expected.trim(),
                    "{}",
                    path.display()
                ),
                Ok(document) => panic!("{} unexpectedly parsed: {document:?}", path.display()),
            }
        } else {
            let document = result.unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            assert!(!document.to_toml_test_json().is_empty());
        }
        count += 1;
    }
    assert!(count >= 60, "only {count} fixtures found");
}

#[test]
fn file_and_reader_entry_points_share_the_parser() {
    let from_file = tomlc99_rs::parse_file("upstream/sample.toml").unwrap();
    let input = std::fs::read("upstream/sample.toml").unwrap();
    let from_reader = tomlc99_rs::parse_reader(std::io::Cursor::new(input)).unwrap();
    assert_eq!(from_file, from_reader);
    assert!(
        tomlc99_rs::parse_file("does-not-exist.toml")
            .unwrap_err()
            .line
            == 0
    );
}

#[test]
fn nul_terminated_and_arbitrary_byte_strings() {
    let document = tomlc99_rs::parse_bytes(b"a = '\xff'\0ignored").unwrap();
    let Some(Node::Value(value)) = document.get("a") else {
        panic!()
    };
    assert_eq!(value.to_string_bytes().unwrap(), b"\xff");
    assert_eq!(value.to_string(), None);
}
