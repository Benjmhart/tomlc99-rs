use crate::{Timestamp, parse_bool, parse_float, parse_int, parse_string, parse_timestamp};

#[derive(Clone, Debug, PartialEq)]
pub struct Document {
    pub(crate) root: Table,
}

impl Document {
    pub fn parse(input: &str) -> Result<Self, crate::Error> {
        crate::parse(input)
    }
    pub fn parse_bytes(input: &[u8]) -> Result<Self, crate::Error> {
        crate::parse_bytes(input)
    }
    pub fn parse_file(path: impl AsRef<std::path::Path>) -> Result<Self, crate::Error> {
        crate::parse_file(path)
    }
    pub fn root(&self) -> &Table {
        &self.root
    }
    pub fn get(&self, key: &str) -> Option<Node<'_>> {
        self.root.get(key)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Table {
    pub(crate) key: Option<Vec<u8>>,
    pub(crate) implicit: bool,
    pub(crate) readonly: bool,
    pub(crate) values: Vec<(Vec<u8>, RawValue)>,
    pub(crate) arrays: Vec<(Vec<u8>, Array)>,
    pub(crate) tables: Vec<(Vec<u8>, Table)>,
}

impl Table {
    pub fn key(&self) -> Option<&[u8]> {
        self.key.as_deref()
    }
    pub fn key_str(&self) -> Option<&str> {
        std::str::from_utf8(self.key()?).ok()
    }
    pub fn value_count(&self) -> usize {
        self.values.len()
    }
    pub fn array_count(&self) -> usize {
        self.arrays.len()
    }
    pub fn table_count(&self) -> usize {
        self.tables.len()
    }
    pub fn is_implicit(&self) -> bool {
        self.implicit
    }
    pub fn is_readonly(&self) -> bool {
        self.readonly
    }

    /// Keys in upstream order: scalar values, then arrays, then tables.
    pub fn keys(&self) -> impl Iterator<Item = &[u8]> {
        self.values
            .iter()
            .map(|entry| entry.0.as_slice())
            .chain(self.arrays.iter().map(|entry| entry.0.as_slice()))
            .chain(self.tables.iter().map(|entry| entry.0.as_slice()))
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.contains_key_bytes(key.as_bytes())
    }
    pub fn contains_key_bytes(&self, key: &[u8]) -> bool {
        self.get_bytes(key).is_some()
    }

    pub fn get(&self, key: &str) -> Option<Node<'_>> {
        self.get_bytes(key.as_bytes())
    }
    pub fn get_bytes(&self, key: &[u8]) -> Option<Node<'_>> {
        let end = key.iter().position(|byte| *byte == 0).unwrap_or(key.len());
        let key = &key[..end];
        if let Some(entry) = self.values.iter().find(|entry| entry.0 == key) {
            return Some(Node::Value(&entry.1));
        }
        if let Some(entry) = self.arrays.iter().find(|entry| entry.0 == key) {
            return Some(Node::Array(&entry.1));
        }
        self.tables
            .iter()
            .find(|entry| entry.0 == key)
            .map(|entry| Node::Table(&entry.1))
    }

    pub fn get_path(&self, path: &[&str]) -> Option<Node<'_>> {
        let (&first, rest) = path.split_first()?;
        let mut node = self.get(first)?;
        for key in rest {
            node = match node {
                Node::Table(table) => table.get(key)?,
                _ => return None,
            };
        }
        Some(node)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArrayKind {
    Unknown,
    Values,
    Arrays,
    Tables,
    Mixed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScalarType {
    Integer,
    Float,
    Boolean,
    String,
    Time,
    Date,
    Timestamp,
    Unknown,
    Mixed,
}

impl ScalarType {
    pub const fn code(self) -> char {
        match self {
            Self::Integer => 'i',
            Self::Float => 'd',
            Self::Boolean => 'b',
            Self::String => 's',
            Self::Time => 't',
            Self::Date => 'D',
            Self::Timestamp => 'T',
            Self::Unknown => 'u',
            Self::Mixed => 'm',
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Array {
    pub(crate) key: Option<Vec<u8>>,
    pub(crate) kind: ArrayKind,
    pub(crate) scalar_type: Option<ScalarType>,
    pub(crate) items: Vec<ArrayItem>,
}

impl Array {
    pub fn key(&self) -> Option<&[u8]> {
        self.key.as_deref()
    }
    pub fn key_str(&self) -> Option<&str> {
        std::str::from_utf8(self.key()?).ok()
    }
    pub fn kind(&self) -> ArrayKind {
        self.kind
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn items(&self) -> &[ArrayItem] {
        &self.items
    }
    pub fn get(&self, index: usize) -> Option<Node<'_>> {
        self.items.get(index).map(Node::from)
    }
    /// Upstream array type: only available for nonempty all-value arrays.
    pub fn scalar_type(&self) -> Option<ScalarType> {
        if self.kind == ArrayKind::Values && !self.items.is_empty() {
            self.scalar_type
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum ArrayItem {
    Value(RawValue),
    Array(Array),
    Table(Table),
}

#[derive(Clone, Copy, Debug)]
pub enum Node<'a> {
    Value(&'a RawValue),
    Array(&'a Array),
    Table(&'a Table),
}

impl<'a> From<&'a ArrayItem> for Node<'a> {
    fn from(item: &'a ArrayItem) -> Self {
        match item {
            ArrayItem::Value(value) => Self::Value(value),
            ArrayItem::Array(array) => Self::Array(array),
            ArrayItem::Table(table) => Self::Table(table),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RawValue {
    pub(crate) raw: Vec<u8>,
    pub(crate) scalar_type: ScalarType,
}

impl RawValue {
    pub fn new(raw: Vec<u8>) -> Self {
        let scalar_type = crate::scalar::scalar_type(&raw);
        Self { raw, scalar_type }
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn raw_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.raw).ok()
    }
    pub fn scalar_type(&self) -> ScalarType {
        self.scalar_type
    }
    pub fn to_string_bytes(&self) -> Option<Vec<u8>> {
        parse_string(&self.raw)
    }
    pub fn to_string(&self) -> Option<String> {
        String::from_utf8(self.to_string_bytes()?).ok()
    }
    pub fn to_bool(&self) -> Option<bool> {
        parse_bool(&self.raw)
    }
    pub fn to_int(&self) -> Option<i64> {
        parse_int(&self.raw)
    }
    pub fn to_float(&self) -> Option<f64> {
        parse_float(&self.raw)
    }
    pub fn to_timestamp(&self) -> Option<Timestamp> {
        parse_timestamp(&self.raw)
    }
}
