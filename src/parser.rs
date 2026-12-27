use crate::scalar::{normalize_string_err, scan_date, scan_time};
use crate::{Array, ArrayItem, ArrayKind, Document, RawValue, ScalarType, Table};
use std::error::Error as StdError;
use std::fmt;
use std::io::Read;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Error {
    pub line: usize,
    pub message: String,
}

impl Error {
    fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "line {}: {}", self.line, self.message)
    }
}
impl StdError for Error {}

/// Parse a NUL-terminated TOML string with tomlc99 semantics.
pub fn parse(input: &str) -> Result<Document, Error> {
    parse_bytes(input.as_bytes())
}

/// Parse bytes through the first NUL, preserving arbitrary byte strings/keys.
pub fn parse_bytes(input: &[u8]) -> Result<Document, Error> {
    let end = input
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(input.len());
    let mut parser = Parser::new(&input[..end]);
    parser.document()
}

/// Read an entire TOML stream and parse it. I/O failures use line zero.
pub fn parse_reader(mut reader: impl Read) -> Result<Document, Error> {
    let mut input = Vec::new();
    reader
        .read_to_end(&mut input)
        .map_err(|error| Error::new(0, error.to_string()))?;
    parse_bytes(&input)
}

/// Open and parse a TOML file, the safe equivalent of `toml_parse_file`.
pub fn parse_file(path: impl AsRef<std::path::Path>) -> Result<Document, Error> {
    let file = std::fs::File::open(path).map_err(|error| Error::new(0, error.to_string()))?;
    parse_reader(file)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TokenKind {
    Dot,
    Comma,
    Equal,
    LBrace,
    RBrace,
    Newline,
    LBracket,
    RBracket,
    String,
}

#[derive(Clone, Copy, Debug)]
struct Token {
    kind: TokenKind,
    line: usize,
    pos: usize,
    len: usize,
    eof: bool,
}

impl Token {
    fn initial() -> Self {
        Self {
            kind: TokenKind::Newline,
            line: 1,
            pos: 0,
            len: 0,
            eof: false,
        }
    }
}

#[derive(Clone, Debug)]
enum Segment {
    Table(Vec<u8>),
    ArrayTable(Vec<u8>, usize),
}

#[derive(Clone, Debug, Default)]
struct Current(Vec<Segment>);

struct Parser<'a> {
    input: &'a [u8],
    tok: Token,
}

impl<'a> Parser<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            tok: Token::initial(),
        }
    }

    fn document(&mut self) -> Result<Document, Error> {
        let mut root = Table::default();
        let mut current = Current::default();
        while !self.tok.eof {
            match self.tok.kind {
                TokenKind::Newline => self.next_token(true)?,
                TokenKind::String => {
                    self.parse_keyval(current_table_mut(&mut root, &current))?;
                    if self.tok.kind != TokenKind::Newline {
                        return Err(self.syntax("extra chars after value"));
                    }
                    self.eat(TokenKind::Newline, true)?;
                }
                TokenKind::LBracket => current = self.parse_select(&mut root)?,
                _ => return Err(self.syntax("syntax error")),
            }
        }
        Ok(Document { root })
    }

    fn raw(&self, token: Token) -> &'a [u8] {
        &self.input[token.pos..token.pos + token.len]
    }
    fn syntax(&self, message: impl Into<String>) -> Error {
        Error::new(self.tok.line, message)
    }

    fn eat(&mut self, expected: TokenKind, dot_special: bool) -> Result<(), Error> {
        if self.tok.kind != expected {
            return Err(Error::new(0, "internal error"));
        }
        self.next_token(dot_special)
    }

    fn next_token(&mut self, dot_special: bool) -> Result<(), Error> {
        let mut line = self.tok.line;
        let mut pos = self.tok.pos;
        for byte in &self.input[pos..pos + self.tok.len] {
            if *byte == b'\n' {
                line += 1;
            }
            pos += 1;
        }
        while pos < self.input.len() {
            let byte = self.input[pos];
            if byte == b'#' {
                pos += 1;
                while pos < self.input.len() && self.input[pos] != b'\n' {
                    pos += 1;
                }
                continue;
            }
            if dot_special && byte == b'.' {
                self.tok = Token {
                    kind: TokenKind::Dot,
                    line,
                    pos,
                    len: 1,
                    eof: false,
                };
                return Ok(());
            }
            let kind = match byte {
                b',' => TokenKind::Comma,
                b'=' => TokenKind::Equal,
                b'{' => TokenKind::LBrace,
                b'}' => TokenKind::RBrace,
                b'[' => TokenKind::LBracket,
                b']' => TokenKind::RBracket,
                b'\n' => TokenKind::Newline,
                b'\r' | b' ' | b'\t' => {
                    pos += 1;
                    continue;
                }
                _ => return self.scan_string(pos, line, dot_special),
            };
            self.tok = Token {
                kind,
                line,
                pos,
                len: 1,
                eof: false,
            };
            return Ok(());
        }
        self.tok = Token {
            kind: TokenKind::Newline,
            line,
            pos: self.input.len(),
            len: 0,
            eof: true,
        };
        Ok(())
    }

    fn scan_string(&mut self, start: usize, line: usize, dot_special: bool) -> Result<(), Error> {
        let input = self.input;
        if input[start..].starts_with(b"'''") {
            let mut cursor = start + 3;
            let Some(relative) = input[cursor..]
                .windows(3)
                .position(|window| window == b"'''")
            else {
                return Err(Error::new(line, "unterminated triple-s-quote"));
            };
            cursor += relative;
            while input.get(cursor + 3) == Some(&b'\'') {
                cursor += 1;
            }
            self.tok = Token {
                kind: TokenKind::String,
                line,
                pos: start,
                len: cursor + 3 - start,
                eof: false,
            };
            return Ok(());
        }
        if input[start..].starts_with(b"\"\"\"") {
            let mut cursor = start + 3;
            loop {
                let Some(relative) = input[cursor..]
                    .windows(3)
                    .position(|window| window == b"\"\"\"")
                else {
                    return Err(Error::new(line, "unterminated triple-d-quote"));
                };
                cursor += relative;
                if cursor > start + 3 && input[cursor - 1] == b'\\' {
                    cursor += 1;
                    continue;
                }
                while input.get(cursor + 3) == Some(&b'"') {
                    cursor += 1;
                }
                break;
            }
            self.validate_basic(input, start + 3, cursor, line, true)?;
            self.tok = Token {
                kind: TokenKind::String,
                line,
                pos: start,
                len: cursor + 3 - start,
                eof: false,
            };
            return Ok(());
        }
        if input[start] == b'\'' {
            let mut cursor = start + 1;
            while cursor < input.len() && input[cursor] != b'\n' && input[cursor] != b'\'' {
                cursor += 1;
            }
            if input.get(cursor) != Some(&b'\'') {
                return Err(Error::new(line, "unterminated s-quote"));
            }
            self.tok = Token {
                kind: TokenKind::String,
                line,
                pos: start,
                len: cursor + 1 - start,
                eof: false,
            };
            return Ok(());
        }
        if input[start] == b'"' {
            let mut cursor = start + 1;
            let mut escape = false;
            let mut hex_required = 0usize;
            while cursor < input.len() {
                let byte = input[cursor];
                if escape {
                    escape = false;
                    if b"btnfr\"\\".contains(&byte) {
                        cursor += 1;
                        continue;
                    }
                    if byte == b'u' {
                        hex_required = 4;
                        cursor += 1;
                        continue;
                    }
                    if byte == b'U' {
                        hex_required = 8;
                        cursor += 1;
                        continue;
                    }
                    return Err(Error::new(line, "bad escape char"));
                }
                if hex_required > 0 {
                    hex_required -= 1;
                    if !matches!(byte, b'0'..=b'9' | b'A'..=b'F') {
                        return Err(Error::new(line, "expect hex char"));
                    }
                    cursor += 1;
                    continue;
                }
                match byte {
                    b'\\' => escape = true,
                    b'\''
                        if input.get(cursor + 1) == Some(&b'\'')
                            && input.get(cursor + 2) == Some(&b'\'') =>
                    {
                        return Err(Error::new(line, "triple-s-quote inside string lit"));
                    }
                    b'\n' => break,
                    b'"' => break,
                    _ => {}
                }
                cursor += 1;
            }
            if input.get(cursor) != Some(&b'"') {
                return Err(Error::new(line, "unterminated quote"));
            }
            self.tok = Token {
                kind: TokenKind::String,
                line,
                pos: start,
                len: cursor + 1 - start,
                eof: false,
            };
            return Ok(());
        }
        if scan_date(&input[start..]).is_some() || scan_time(&input[start..]).is_some() {
            let mut cursor = start;
            while input
                .get(cursor)
                .is_some_and(|byte| b"0123456789.:+-Tt Zz".contains(byte))
            {
                cursor += 1;
            }
            while cursor > start && input[cursor - 1] == b' ' {
                cursor -= 1;
            }
            self.tok = Token {
                kind: TokenKind::String,
                line,
                pos: start,
                len: cursor - start,
                eof: false,
            };
            return Ok(());
        }
        let mut cursor = start;
        while cursor < input.len() && input[cursor] != b'\n' {
            let byte = input[cursor];
            if byte == b'.' && dot_special {
                break;
            }
            if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'_' | b'.') {
                cursor += 1;
            } else {
                break;
            }
        }
        self.tok = Token {
            kind: TokenKind::String,
            line,
            pos: start,
            len: cursor - start,
            eof: false,
        };
        Ok(())
    }

    fn validate_basic(
        &self,
        input: &[u8],
        start: usize,
        end: usize,
        line: usize,
        multiline: bool,
    ) -> Result<(), Error> {
        let mut cursor = start;
        let mut escape = false;
        let mut hex_required = 0usize;
        while cursor < end {
            let byte = input[cursor];
            if escape {
                escape = false;
                if b"btnfr\"\\".contains(&byte) {
                    cursor += 1;
                    continue;
                }
                if byte == b'u' {
                    hex_required = 4;
                    cursor += 1;
                    continue;
                }
                if byte == b'U' {
                    hex_required = 8;
                    cursor += 1;
                    continue;
                }
                if multiline {
                    let mut lookahead = cursor;
                    while matches!(input.get(lookahead), Some(b' ' | b'\t' | b'\r')) {
                        lookahead += 1;
                    }
                    if input.get(lookahead) == Some(&b'\n') {
                        cursor += 1;
                        continue;
                    }
                }
                return Err(Error::new(line, "bad escape char"));
            }
            if hex_required > 0 {
                hex_required -= 1;
                if !matches!(byte, b'0'..=b'9' | b'A'..=b'F') {
                    return Err(Error::new(line, "expect hex char"));
                }
                cursor += 1;
                continue;
            }
            if byte == b'\\' {
                escape = true;
            }
            cursor += 1;
        }
        if escape {
            return Err(Error::new(line, "expect an escape char"));
        }
        if hex_required > 0 {
            return Err(Error::new(line, "expected more hex char"));
        }
        Ok(())
    }

    fn normalize_key(&self, token: Token) -> Result<Vec<u8>, Error> {
        let raw = self.raw(token);
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        let quote = raw[0];
        let mut key = if matches!(quote, b'\'' | b'"') {
            let triple = raw.get(1) == Some(&quote) && raw.get(2) == Some(&quote);
            let (start, end) = if triple {
                (3, raw.len().saturating_sub(3))
            } else {
                (1, raw.len().saturating_sub(1))
            };
            if start > end {
                return Err(Error::new(token.line, "bad key"));
            }
            if quote == b'\'' {
                raw[start..end].to_vec()
            } else {
                normalize_string_err(&raw[start..end], true, triple)
                    .map_err(|message| Error::new(token.line, message))?
            }
        } else {
            if !raw
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            {
                return Err(Error::new(token.line, "bad key"));
            }
            raw.to_vec()
        };
        let end = key.iter().position(|byte| *byte == 0).unwrap_or(key.len());
        key.truncate(end);
        if key.contains(&b'\n') {
            return Err(Error::new(token.line, "bad key"));
        }
        Ok(key)
    }

    fn parse_keyval(&mut self, table: &mut Table) -> Result<(), Error> {
        if table.readonly {
            return Err(self.syntax("cannot insert new entry into existing table"));
        }
        let key_token = self.tok;
        self.eat(TokenKind::String, true)?;
        if self.tok.kind == TokenKind::Dot {
            let key = self.normalize_key(key_token)?;
            let index = if let Some(index) = table.tables.iter().position(|entry| entry.0 == key) {
                index
            } else {
                self.create_keytable(table, key_token)?
            };
            self.next_token(true)?;
            return self.parse_keyval(&mut table.tables[index].1);
        }
        if self.tok.kind != TokenKind::Equal {
            return Err(self.syntax("missing ="));
        }
        self.next_token(false)?;
        match self.tok.kind {
            TokenKind::String => {
                let key = self.normalize_key(key_token)?;
                self.ensure_absent(table, &key, key_token.line)?;
                let value = RawValue::new(self.raw(self.tok).to_vec());
                table.values.push((key, value));
                self.next_token(true)
            }
            TokenKind::LBracket => {
                let key = self.normalize_key(key_token)?;
                self.ensure_absent(table, &key, key_token.line)?;
                let mut array = self.parse_array()?;
                array.key = Some(key.clone());
                table.arrays.push((key, array));
                Ok(())
            }
            TokenKind::LBrace => {
                let index = self.create_keytable(table, key_token)?;
                self.parse_inline_table(&mut table.tables[index].1)
            }
            _ => Err(self.syntax("syntax error")),
        }
    }

    fn parse_array(&mut self) -> Result<Array, Error> {
        self.eat(TokenKind::LBracket, false)?;
        let mut array = Array {
            key: None,
            kind: ArrayKind::Unknown,
            scalar_type: None,
            items: Vec::new(),
        };
        loop {
            self.skip_newlines(false)?;
            if self.tok.kind == TokenKind::RBracket {
                break;
            }
            match self.tok.kind {
                TokenKind::String => {
                    update_array_kind(&mut array.kind, ArrayKind::Values);
                    let value = RawValue::new(self.raw(self.tok).to_vec());
                    if array.items.is_empty() {
                        array.scalar_type = Some(value.scalar_type());
                    } else if array.scalar_type != Some(value.scalar_type()) {
                        array.scalar_type = Some(ScalarType::Mixed);
                    }
                    array.items.push(ArrayItem::Value(value));
                    self.eat(TokenKind::String, false)?;
                }
                TokenKind::LBracket => {
                    update_array_kind(&mut array.kind, ArrayKind::Arrays);
                    let nested = self.parse_array()?;
                    array.items.push(ArrayItem::Array(nested));
                }
                TokenKind::LBrace => {
                    update_array_kind(&mut array.kind, ArrayKind::Tables);
                    let mut table = Table::default();
                    self.parse_inline_table(&mut table)?;
                    array.items.push(ArrayItem::Table(table));
                }
                _ => return Err(self.syntax("syntax error")),
            }
            self.skip_newlines(false)?;
            if self.tok.kind == TokenKind::Comma {
                self.eat(TokenKind::Comma, false)?;
                continue;
            }
            break;
        }
        self.eat(TokenKind::RBracket, true)?;
        Ok(array)
    }

    fn parse_inline_table(&mut self, table: &mut Table) -> Result<(), Error> {
        self.eat(TokenKind::LBrace, true)?;
        loop {
            if self.tok.kind == TokenKind::Newline {
                return Err(self.syntax("newline not allowed in inline table"));
            }
            if self.tok.kind == TokenKind::RBrace {
                break;
            }
            if self.tok.kind != TokenKind::String {
                return Err(self.syntax("expect a string"));
            }
            self.parse_keyval(table)?;
            if self.tok.kind == TokenKind::Newline {
                return Err(self.syntax("newline not allowed in inline table"));
            }
            if self.tok.kind == TokenKind::Comma {
                self.eat(TokenKind::Comma, true)?;
                continue;
            }
            break;
        }
        self.eat(TokenKind::RBrace, true)?;
        table.readonly = true;
        Ok(())
    }

    fn skip_newlines(&mut self, dot_special: bool) -> Result<(), Error> {
        while self.tok.kind == TokenKind::Newline && !self.tok.eof {
            self.next_token(dot_special)?;
        }
        Ok(())
    }

    fn parse_select(&mut self, root: &mut Table) -> Result<Current, Error> {
        let array_table = self.input.get(self.tok.pos + 1) == Some(&b'[');
        self.eat(TokenKind::LBracket, true)?;
        if array_table {
            self.eat(TokenKind::LBracket, true)?;
        }
        let line = self.tok.line;
        let mut path = Vec::new();
        loop {
            if path.len() >= 10 {
                return Err(Error::new(
                    line,
                    "table path is too deep; max allowed is 10.",
                ));
            }
            if self.tok.kind != TokenKind::String {
                return Err(Error::new(line, "invalid or missing key"));
            }
            let token = self.tok;
            let key = self.normalize_key(token)?;
            path.push((key, token));
            self.next_token(true)?;
            if self.tok.kind == TokenKind::RBracket {
                break;
            }
            if self.tok.kind != TokenKind::Dot {
                return Err(Error::new(line, "invalid key"));
            }
            self.next_token(true)?;
        }
        let Some((last, last_token)) = path.pop() else {
            return Err(Error::new(line, "empty table selector"));
        };
        let mut current = Current::default();
        for (key, token) in path {
            let found = find(current_table_mut(root, &current), &key);
            match found {
                Found::Table(_) => {
                    current.0.push(Segment::Table(key));
                }
                Found::Array(_) => {
                    let index = {
                        let table = current_table_mut(root, &current);
                        let array = &table.arrays.iter().find(|entry| entry.0 == key).unwrap().1;
                        if array.kind != ArrayKind::Tables || array.items.is_empty() {
                            return Err(Error::new(0, "internal error"));
                        }
                        array.items.len() - 1
                    };
                    current.0.push(Segment::ArrayTable(key, index));
                }
                Found::Value => return Err(Error::new(token.line, "key exists")),
                Found::Missing => {
                    let parent = current_table_mut(root, &current);
                    parent.tables.push((
                        key.clone(),
                        Table {
                            key: Some(key.clone()),
                            implicit: true,
                            ..Table::default()
                        },
                    ));
                    current.0.push(Segment::Table(key));
                }
            }
        }
        if array_table {
            let parent = current_table_mut(root, &current);
            let array_index =
                if let Some(index) = parent.arrays.iter().position(|entry| entry.0 == last) {
                    index
                } else {
                    if find(parent, &last) != Found::Missing {
                        return Err(Error::new(last_token.line, "key exists"));
                    }
                    let array = Array {
                        key: Some(last.clone()),
                        kind: ArrayKind::Tables,
                        scalar_type: None,
                        items: Vec::new(),
                    };
                    parent.arrays.push((last.clone(), array));
                    parent.arrays.len() - 1
                };
            let array = &mut parent.arrays[array_index].1;
            if array.kind != ArrayKind::Tables {
                return Err(Error::new(last_token.line, "array mismatch"));
            }
            array.items.push(ArrayItem::Table(Table {
                key: Some(b"__anon__".to_vec()),
                ..Table::default()
            }));
            current
                .0
                .push(Segment::ArrayTable(last, array.items.len() - 1));
        } else {
            let parent = current_table_mut(root, &current);
            self.create_keytable(parent, last_token)?;
            current.0.push(Segment::Table(last));
        }
        if self.tok.kind != TokenKind::RBracket {
            return Err(Error::new(self.tok.line, "expects ]"));
        }
        if array_table {
            if self.input.get(self.tok.pos + 1) != Some(&b']') {
                return Err(Error::new(self.tok.line, "expects ]]"));
            }
            self.eat(TokenKind::RBracket, true)?;
        }
        self.eat(TokenKind::RBracket, true)?;
        if self.tok.kind != TokenKind::Newline {
            return Err(Error::new(self.tok.line, "extra chars after ] or ]]"));
        }
        Ok(current)
    }

    fn create_keytable(&self, table: &mut Table, token: Token) -> Result<usize, Error> {
        let key = self.normalize_key(token)?;
        if let Some(index) = table.tables.iter().position(|entry| entry.0 == key) {
            if table.tables[index].1.implicit {
                table.tables[index].1.implicit = false;
                return Ok(index);
            }
            return Err(Error::new(token.line, "key exists"));
        }
        if find(table, &key) != Found::Missing {
            return Err(Error::new(token.line, "key exists"));
        }
        table.tables.push((
            key.clone(),
            Table {
                key: Some(key),
                ..Table::default()
            },
        ));
        Ok(table.tables.len() - 1)
    }

    fn ensure_absent(&self, table: &Table, key: &[u8], line: usize) -> Result<(), Error> {
        if find(table, key) == Found::Missing {
            Ok(())
        } else {
            Err(Error::new(line, "key exists"))
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Found {
    Value,
    Array(usize),
    Table(usize),
    Missing,
}

fn find(table: &Table, key: &[u8]) -> Found {
    if table.values.iter().any(|entry| entry.0 == key) {
        return Found::Value;
    }
    if let Some(index) = table.arrays.iter().position(|entry| entry.0 == key) {
        return Found::Array(index);
    }
    if let Some(index) = table.tables.iter().position(|entry| entry.0 == key) {
        return Found::Table(index);
    }
    Found::Missing
}

fn current_table_mut<'a>(root: &'a mut Table, current: &Current) -> &'a mut Table {
    let mut table = root;
    for segment in &current.0 {
        table = match segment {
            Segment::Table(key) => {
                let index = table
                    .tables
                    .iter()
                    .position(|entry| &entry.0 == key)
                    .expect("internal table path");
                &mut table.tables[index].1
            }
            Segment::ArrayTable(key, item) => {
                let array_index = table
                    .arrays
                    .iter()
                    .position(|entry| &entry.0 == key)
                    .expect("internal array path");
                match &mut table.arrays[array_index].1.items[*item] {
                    ArrayItem::Table(table) => table,
                    _ => panic!("internal array-table path"),
                }
            }
        };
    }
    table
}

fn update_array_kind(kind: &mut ArrayKind, next: ArrayKind) {
    *kind = match (*kind, next) {
        (ArrayKind::Unknown, next) => next,
        (current, next) if current == next => current,
        _ => ArrayKind::Mixed,
    };
}
