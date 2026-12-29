//! Declarative, user-defined binary structures.
//!
//! A structure definition is a small JSON document describing a layout as a
//! sequence of named fields. Fields may have explicit offsets relative to the
//! structure start, primitive integer/float types, arrays, nested named
//! structures and endianness overrides. Integer or pointer fields annotated
//! with a `space` (`file`, `va` or `rva`) also produce a document reference
//! that can be resolved and navigated to.
//!
//! Parsing is defensive: reads are bounds-checked, array/field/nesting limits
//! prevent runaway layouts, and a structure which extends past EOF produces
//! explicit out-of-bounds fields instead of panicking.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::binary::BinaryInfo;

/// Maximum number of elements parsed for a single array field.
pub const MAX_ARRAY_ITEMS: usize = 4096;
/// Maximum nesting depth for structures containing structures.
pub const MAX_NESTING_DEPTH: usize = 32;
/// Maximum number of parsed fields (including array elements and children).
pub const MAX_TOTAL_FIELDS: usize = 100_000;

/// Byte order used to decode multi-byte values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endian {
    Little,
    Big,
}

impl Endian {
    pub const fn label(self) -> &'static str {
        match self {
            Endian::Little => "little",
            Endian::Big => "big",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "le" | "little" | "little-endian" | "little_endian" => Some(Endian::Little),
            "be" | "big" | "big-endian" | "big_endian" => Some(Endian::Big),
            _ => None,
        }
    }
}

/// Address space a pointer/reference field points into.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReferenceSpace {
    File,
    Virtual,
    Rva,
}

impl ReferenceSpace {
    pub const fn label(self) -> &'static str {
        match self {
            ReferenceSpace::File => "file",
            ReferenceSpace::Virtual => "va",
            ReferenceSpace::Rva => "rva",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "file" | "offset" | "off" | "file-offset" => Some(ReferenceSpace::File),
            "va" | "virtual" | "v" | "address" => Some(ReferenceSpace::Virtual),
            "rva" | "relative" | "r" => Some(ReferenceSpace::Rva),
            _ => None,
        }
    }
}

/// Parsed field type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeSpec {
    UInt(u16),
    Int(u16),
    Float(u16),
    /// Pointer with the given width in bytes.
    Pointer(u8),
    /// Named nested structure.
    Named(String),
}

impl TypeSpec {
    pub fn json_name(&self) -> String {
        match self {
            TypeSpec::UInt(bits) => format!("u{bits}"),
            TypeSpec::Int(bits) => format!("i{bits}"),
            TypeSpec::Float(bits) => format!("f{bits}"),
            TypeSpec::Pointer(_) => "pointer".to_string(),
            TypeSpec::Named(name) => name.clone(),
        }
    }

}

/// One field in a declarative structure definition.
#[derive(Clone, Debug, PartialEq)]
pub struct FieldDef {
    pub name: String,
    pub ty: TypeSpec,
    /// Explicit offset relative to the enclosing structure start.
    pub offset: Option<u64>,
    /// Fixed array length (from `array`/`count` or a `type[N]` suffix).
    pub array: Option<usize>,
    /// Per-field endianness override.
    pub endian: Option<Endian>,
    /// Declares that an integer/pointer field holds a document reference.
    pub space: Option<ReferenceSpace>,
}

impl FieldDef {
    pub fn type_label(&self) -> String {
        match &self.ty {
            TypeSpec::Pointer(width) => format!("pointer{width}"),
            other => other.json_name(),
        }
    }

    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("name".into(), Value::String(self.name.clone()));
        obj.insert("type".into(), Value::String(self.ty.json_name()));
        if let TypeSpec::Pointer(width) = self.ty {
            obj.insert("width".into(), json!(width));
        }
        if let Some(offset) = self.offset {
            obj.insert("offset".into(), json!(offset));
        }
        if let Some(array) = self.array {
            obj.insert("array".into(), json!(array));
        }
        if let Some(endian) = self.endian {
            obj.insert("endian".into(), Value::String(endian.label().into()));
        }
        if let Some(space) = self.space {
            obj.insert("space".into(), Value::String(space.label().into()));
        }
        Value::Object(obj)
    }
}

/// A complete declarative structure (with optional nested named structures).
#[derive(Clone, Debug, PartialEq)]
pub struct StructureDef {
    pub name: String,
    pub endian: Option<Endian>,
    pub fields: Vec<FieldDef>,
    pub structs: BTreeMap<String, StructureDef>,
}

impl StructureDef {
    /// Parse a single structure definition object.
    pub fn from_json_value(value: &Value, default_name: Option<&str>) -> Result<Self, String> {
        let object = value
            .as_object()
            .ok_or_else(|| "Structure definition must be a JSON object".to_string())?;
        let name = match object.get("name") {
            Some(Value::String(text)) if !text.trim().is_empty() => text.trim().to_string(),
            Some(Value::String(_)) => {
                return Err("Structure name must not be empty".into());
            }
            Some(other) => {
                return Err(format!("Structure name must be a string, got {other}"));
            }
            None => default_name
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_string)
                .ok_or_else(|| "Structure definition is missing a name".to_string())?,
        };
        let endian = match object.get("endian") {
            Some(value) => Some(parse_endian(value, "endian")?),
            None => None,
        };
        let mut structs = BTreeMap::new();
        if let Some(nested) = object.get("structs") {
            let nested = nested
                .as_object()
                .ok_or_else(|| format!("{name}: `structs` must be a JSON object"))?;
            for (nested_name, nested_value) in nested {
                let def = StructureDef::from_json_value(nested_value, Some(nested_name))
                    .map_err(|err| format!("{name}: nested structure '{nested_name}': {err}"))?;
                structs.insert(nested_name.clone(), def);
            }
        }
        let field_values = match object.get("fields") {
            Some(Value::Array(fields)) => fields.as_slice(),
            Some(_) => return Err(format!("{name}: `fields` must be an array")),
            None => &[],
        };
        let mut fields = Vec::with_capacity(field_values.len());
        for (index, field) in field_values.iter().enumerate() {
            let def = parse_field_def(field).map_err(|err| format!("{name}: field {index}: {err}"))?;
            fields.push(def);
        }
        Ok(Self {
            name,
            endian,
            fields,
            structs,
        })
    }

    /// Canonical JSON representation used for sidecar storage.
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("name".into(), Value::String(self.name.clone()));
        if let Some(endian) = self.endian {
            obj.insert("endian".into(), Value::String(endian.label().into()));
        }
        obj.insert(
            "fields".into(),
            Value::Array(self.fields.iter().map(FieldDef::to_json_value).collect()),
        );
        if !self.structs.is_empty() {
            let mut nested = Map::new();
            for (name, def) in &self.structs {
                nested.insert(name.clone(), def.to_json_value());
            }
            obj.insert("structs".into(), Value::Object(nested));
        }
        Value::Object(obj)
    }
}

fn parse_endian(value: &Value, context: &str) -> Result<Endian, String> {
    let raw = value
        .as_str()
        .ok_or_else(|| format!("`{context}` must be a string (`little` or `big`)"))?;
    Endian::parse(raw).ok_or_else(|| format!("Invalid endian `{raw}` (expected little or big)"))
}

fn parse_u64_value(value: &Value, context: &str) -> Result<u64, String> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| format!("`{context}` must be a non-negative integer")),
        Value::String(text) => parse_u64_text(text)
            .ok_or_else(|| format!("`{context}` is not a valid number: {text}")),
        _ => Err(format!("`{context}` must be an integer or numeric string")),
    }
}

fn parse_u64_text(text: &str) -> Option<u64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(bin) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
        u64::from_str_radix(bin, 2).ok()
    } else {
        text.parse().ok()
    }
}

fn parse_field_def(value: &Value) -> Result<FieldDef, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "field definition must be a JSON object".to_string())?;
    let name = match object.get("name") {
        Some(Value::String(text)) if !text.trim().is_empty() => text.trim().to_string(),
        Some(Value::String(_)) => return Err("field name must not be empty".into()),
        Some(other) => return Err(format!("field name must be a string, got {other}")),
        None => return Err("field is missing `name`".into()),
    };
    let raw_type = object
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("field '{name}': `type` must be a string"))?;
    let width = match object.get("width") {
        Some(width) => {
            let width = parse_u64_value(width, "width")?;
            Some(
                u8::try_from(width)
                    .ok()
                    .filter(|width| matches!(width, 1 | 2 | 4 | 8))
                    .ok_or_else(|| {
                        format!("field '{name}': `width` must be 1, 2, 4 or 8 bytes")
                    })?,
            )
        }
        None => None,
    };
    let (ty, suffix_array) = parse_type_spec(raw_type, width, &name)?;

    let explicit_array = match (object.get("array"), object.get("count")) {
        (Some(a), Some(b)) => {
            let a = parse_array_len(a, "array")?;
            let b = parse_array_len(b, "count")?;
            if a != b {
                return Err(format!(
                    "field '{name}': `array` and `count` disagree ({a} vs {b})"
                ));
            }
            Some(a)
        }
        (Some(a), None) => Some(parse_array_len(a, "array")?),
        (None, Some(b)) => Some(parse_array_len(b, "count")?),
        (None, None) => None,
    };
    let array = match (suffix_array, explicit_array) {
        (Some(a), Some(b)) if a != b => {
            return Err(format!(
                "field '{name}': type suffix length {a} disagrees with array length {b}"
            ));
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let offset = match object.get("offset") {
        Some(value) => Some(parse_u64_value(value, "offset")?),
        None => None,
    };
    let endian = match object.get("endian") {
        Some(value) => Some(parse_endian(value, "endian")?),
        None => None,
    };
    let space = match object.get("space") {
        Some(Value::String(raw)) => Some(
            ReferenceSpace::parse(raw)
                .ok_or_else(|| format!("field '{name}': invalid space `{raw}`"))?,
        ),
        Some(_) => return Err(format!("field '{name}': `space` must be a string")),
        None => None,
    };
    if space.is_some() && !matches!(ty, TypeSpec::UInt(_) | TypeSpec::Int(_) | TypeSpec::Pointer(_)) {
        return Err(format!(
            "field '{name}': `space` only applies to integer or pointer fields"
        ));
    }
    Ok(FieldDef {
        name,
        ty,
        offset,
        array,
        endian,
        space,
    })
}

fn parse_array_len(value: &Value, key: &str) -> Result<usize, String> {
    let raw = parse_u64_value(value, key)?;
    let len = usize::try_from(raw).map_err(|_| format!("`{key}` is too large"))?;
    if len == 0 {
        return Err(format!("`{key}` must be at least 1"));
    }
    Ok(len)
}

fn parse_type_spec(
    raw: &str,
    width: Option<u8>,
    field_name: &str,
) -> Result<(TypeSpec, Option<usize>), String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(format!("field '{field_name}': `type` is empty"));
    }
    let (base, suffix_array) = if let Some(open) = raw.rfind('[') {
        if !raw.ends_with(']') {
            return Err(format!(
                "field '{field_name}': malformed array type `{raw}`"
            ));
        }
        let count_text = &raw[open + 1..raw.len() - 1];
        let count = parse_u64_text(count_text)
            .and_then(|value| usize::try_from(value).ok())
            .filter(|&value| value > 0)
            .ok_or_else(|| format!("field '{field_name}': invalid array length `{count_text}`"))?;
        (raw[..open].trim(), Some(count))
    } else {
        (raw, None)
    };
    let lower = base.to_ascii_lowercase();
    let ty = match lower.as_str() {
        "u8" | "uint8" | "byte" => TypeSpec::UInt(8),
        "u16" | "uint16" | "word" => TypeSpec::UInt(16),
        "u32" | "uint32" | "dword" => TypeSpec::UInt(32),
        "u64" | "uint64" | "qword" => TypeSpec::UInt(64),
        "i8" | "int8" | "sbyte" => TypeSpec::Int(8),
        "i16" | "int16" | "short" => TypeSpec::Int(16),
        "i32" | "int32" | "int" => TypeSpec::Int(32),
        "i64" | "int64" | "long" => TypeSpec::Int(64),
        "f32" | "float" | "float32" => TypeSpec::Float(32),
        "f64" | "double" | "float64" => TypeSpec::Float(64),
        "ptr" | "pointer" => {
            let width = width.unwrap_or(4);
            if !matches!(width, 1 | 2 | 4 | 8) {
                return Err(format!(
                    "field '{field_name}': pointer width must be 1, 2, 4 or 8 bytes"
                ));
            }
            TypeSpec::Pointer(width)
        }
        _ => {
            if width.is_some() {
                return Err(format!(
                    "field '{field_name}': `width` only applies to pointer fields"
                ));
            }
            if base.is_empty() {
                return Err(format!("field '{field_name}': missing type name"));
            }
            TypeSpec::Named(base.to_string())
        }
    };
    if width.is_some() && !matches!(ty, TypeSpec::Pointer(_)) {
        return Err(format!(
            "field '{field_name}': `width` only applies to pointer fields"
        ));
    }
    Ok((ty, suffix_array))
}

/// Parse one structure definition, an array of definitions, or a map/object of
/// named definitions. A single definition object is identified by having a
/// `fields` array; maps may also be wrapped under `structures`/`definitions`.
pub fn parse_structure_document(value: &Value) -> Result<Vec<StructureDef>, String> {
    let defs = match value {
        Value::Array(items) => {
            if items.is_empty() {
                return Err("Structure definition array is empty".into());
            }
            let mut defs = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                defs.push(
                    StructureDef::from_json_value(item, None)
                        .map_err(|err| format!("Structure {index}: {err}"))?,
                );
            }
            defs
        }
        Value::Object(object) => {
            if object.contains_key("fields") {
                vec![StructureDef::from_json_value(value, None)?]
            } else if let Some(inner) = object
                .get("structures")
                .or_else(|| object.get("definitions"))
            {
                parse_structure_document(inner)?
            } else if let Some(Value::Object(nested)) = object.get("structs")
                && !object.contains_key("name")
            {
                let mut defs = Vec::new();
                for (name, item) in nested {
                    defs.push(
                        StructureDef::from_json_value(item, Some(name))
                            .map_err(|err| format!("Structure '{name}': {err}"))?,
                    );
                }
                defs
            } else {
                let mut defs = Vec::new();
                for (name, item) in object {
                    defs.push(
                        StructureDef::from_json_value(item, Some(name))
                            .map_err(|err| format!("Structure '{name}': {err}"))?,
                    );
                }
                defs
            }
        }
        _ => {
            return Err(
                "Expected a structure definition object, an array of definitions, or a name map"
                    .into(),
            );
        }
    };
    let mut seen = std::collections::BTreeSet::new();
    for def in &defs {
        if def.name.trim().is_empty() {
            return Err("Structure name must not be empty".into());
        }
        if !seen.insert(def.name.clone()) {
            return Err(format!("Duplicate structure definition '{}'", def.name));
        }
    }
    Ok(defs)
}

/// Parse structure definitions from JSON text.
pub fn parse_structure_json(text: &str) -> Result<Vec<StructureDef>, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|err| format!("Invalid structure JSON: {err}"))?;
    parse_structure_document(&value)
}

/// Value produced for one parsed field.
#[derive(Clone, Debug, PartialEq)]
pub enum FieldValue {
    Unsigned(u64),
    Signed(i64),
    Float(f64),
    Pointer(u64),
    Struct,
    Array,
    Invalid,
}

impl FieldValue {
    pub fn kind(&self) -> &'static str {
        match self {
            FieldValue::Unsigned(_) => "unsigned",
            FieldValue::Signed(_) => "signed",
            FieldValue::Float(_) => "float",
            FieldValue::Pointer(_) => "pointer",
            FieldValue::Struct => "struct",
            FieldValue::Array => "array",
            FieldValue::Invalid => "invalid",
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            FieldValue::Unsigned(value) | FieldValue::Pointer(value) => json!(value),
            FieldValue::Signed(value) => json!(value),
            FieldValue::Float(value) => serde_json::Number::from_f64(*value)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            FieldValue::Struct | FieldValue::Array | FieldValue::Invalid => Value::Null,
        }
    }
}

/// Resolved document reference produced by a pointer/reference field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructureReference {
    pub space: ReferenceSpace,
    pub target: u64,
    /// File offset resolved through the document's address helpers.
    pub resolved_offset: Option<u64>,
}

/// One parsed field (with children for nested structures and arrays).
#[derive(Clone, Debug, PartialEq)]
pub struct ParsedField {
    pub name: String,
    pub type_name: String,
    /// Absolute file offset of this field.
    pub offset: u64,
    /// Declared size in bytes (element size for sum of array).
    pub size: u64,
    pub endian: Endian,
    pub value: FieldValue,
    pub display: String,
    pub reference: Option<StructureReference>,
    pub children: Vec<ParsedField>,
    pub error: Option<String>,
    /// True when the field extends past the end of the available bytes.
    pub truncated: bool,
}

impl ParsedField {
    /// File-offset range to highlight for this field, clipped to the document
    /// length. Zero-length/truncated fields still highlight one byte when they
    /// start inside the file; fields wholly past EOF return `None`.
    pub fn selection_range(&self, file_len: u64) -> Option<(u64, u64)> {
        if self.offset >= file_len {
            return None;
        }
        let end = self
            .offset
            .saturating_add(self.size.max(1))
            .min(file_len);
        (end > self.offset).then_some((self.offset, end))
    }

    pub fn to_json(&self) -> Value {
        let children: Vec<Value> = self.children.iter().map(ParsedField::to_json).collect();
        json!({
            "name": self.name,
            "type": self.type_name,
            "offset": self.offset,
            "size": self.size,
            "endian": self.endian.label(),
            "value_kind": self.value.kind(),
            "value": self.value.to_json(),
            "display": self.display,
            "reference": match &self.reference {
                Some(reference) => json!({
                    "space": reference.space.label(),
                    "target": reference.target,
                    "offset": reference.resolved_offset,
                }),
                None => Value::Null,
            },
            "truncated": self.truncated,
            "error": self.error,
            "children": children,
        })
    }
}

/// Result of parsing a structure at a document base offset.
#[derive(Clone, Debug, PartialEq)]
pub struct ParsedStructure {
    pub name: String,
    pub base_offset: u64,
    pub endian: Endian,
    pub size: u64,
    pub fields: Vec<ParsedField>,
    pub truncated: bool,
}

impl ParsedStructure {
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "base_offset": self.base_offset,
            "endian": self.endian.label(),
            "size": self.size,
            "truncated": self.truncated,
            "fields": self.fields.iter().map(ParsedField::to_json).collect::<Vec<_>>(),
        })
    }
}

/// Resolve a reference value to a file offset using the document's parsed
/// binary metadata and optional image-base override.
pub fn resolve_reference(
    info: Option<&BinaryInfo>,
    file_len: u64,
    base_override: Option<u64>,
    space: ReferenceSpace,
    target: u64,
) -> Option<u64> {
    match space {
        ReferenceSpace::File => (target < file_len).then_some(target),
        ReferenceSpace::Virtual => info
            .and_then(|info| info.describe_address_with_base(target, base_override).offset)
            .or_else(|| {
                (info.is_none() && target < file_len).then_some(target)
            }),
        ReferenceSpace::Rva => info.and_then(|info| {
            info.address_to_offset_with_base(target, base_override)
                .or_else(|| info.address_to_offset(target))
        }),
    }
}

/// Parse `def` at `base` from an in-memory byte slice. `resolver` maps a
/// reference space/value to a file offset (or `None` when unresolved).
#[allow(dead_code)]
pub fn parse_structure(
    def: &StructureDef,
    bytes: &[u8],
    base: u64,
    resolver: &dyn Fn(ReferenceSpace, u64) -> Option<u64>,
) -> ParsedStructure {
    let len = bytes.len() as u64;
    parse_structure_with(
        def,
        base,
        len,
        |offset, read_len| {
            let start = usize::try_from(offset).ok()?;
            let end = start.checked_add(read_len)?;
            bytes.get(start..end).map(<[u8]>::to_vec)
        },
        resolver,
    )
}

/// Parse `def` at `base` using a caller-provided reader. The reader receives an
/// absolute file offset and byte count and must return exactly that many bytes
/// or `None` when the range is outside the document.
pub fn parse_structure_with<F>(
    def: &StructureDef,
    base: u64,
    file_len: u64,
    mut read: F,
    resolver: &dyn Fn(ReferenceSpace, u64) -> Option<u64>,
) -> ParsedStructure
where
    F: FnMut(u64, usize) -> Option<Vec<u8>>,
{
    let env = TypeEnv::build(def);
    let root_endian = def.endian.unwrap_or(Endian::Little);
    let mut ctx = ParseCtx {
        file_len,
        read: &mut read,
        resolver,
        truncated: false,
        fields_emitted: 0,
    };
    let (fields, size, body_truncated) =
        parse_body(def, base, root_endian, None, &env, &mut ctx, 0);
    ParsedStructure {
        name: def.name.clone(),
        base_offset: base,
        endian: root_endian,
        size,
        fields,
        truncated: body_truncated || ctx.truncated,
    }
}

struct TypeEnv<'a> {
    defs: BTreeMap<&'a str, &'a StructureDef>,
}

impl<'a> TypeEnv<'a> {
    fn build(root: &'a StructureDef) -> Self {
        let mut defs = BTreeMap::new();
        fn add<'a>(def: &'a StructureDef, defs: &mut BTreeMap<&'a str, &'a StructureDef>) {
            if !def.name.is_empty() {
                defs.entry(def.name.as_str()).or_insert(def);
            }
            for nested in def.structs.values() {
                add(nested, defs);
            }
        }
        add(root, &mut defs);
        Self { defs }
    }

    fn lookup(&self, name: &str) -> Option<&'a StructureDef> {
        self.defs.get(name).copied().or_else(|| {
            self.defs
                .iter()
                .find_map(|(candidate, def)| candidate.eq_ignore_ascii_case(name).then_some(*def))
        })
    }
}

struct ParseCtx<'a> {
    file_len: u64,
    read: &'a mut dyn FnMut(u64, usize) -> Option<Vec<u8>>,
    resolver: &'a dyn Fn(ReferenceSpace, u64) -> Option<u64>,
    truncated: bool,
    fields_emitted: usize,
}

impl ParseCtx<'_> {
    fn claim_field(&mut self) -> bool {
        if self.fields_emitted >= MAX_TOTAL_FIELDS {
            self.truncated = true;
            false
        } else {
            self.fields_emitted += 1;
            true
        }
    }

    fn read_exact(&mut self, offset: u64, size: usize) -> Option<Vec<u8>> {
        if size == 0 {
            return Some(Vec::new());
        }
        let end = offset.checked_add(size as u64)?;
        if end > self.file_len {
            return None;
        }
        let bytes = (self.read)(offset, size)?;
        (bytes.len() == size).then_some(bytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScalarKind {
    UInt(u16),
    Int(u16),
    Float(u16),
    Pointer(u8),
}

impl ScalarKind {
    fn byte_len(self) -> usize {
        match self {
            ScalarKind::UInt(bits) | ScalarKind::Int(bits) | ScalarKind::Float(bits) => {
                (bits / 8) as usize
            }
            ScalarKind::Pointer(width) => width as usize,
        }
    }

    fn type_label(self) -> String {
        match self {
            ScalarKind::UInt(bits) => format!("u{bits}"),
            ScalarKind::Int(bits) => format!("i{bits}"),
            ScalarKind::Float(bits) => format!("f{bits}"),
            ScalarKind::Pointer(width) => format!("pointer{width}"),
        }
    }
}

fn parse_body<'a>(
    def: &'a StructureDef,
    base_abs: u64,
    inherited_endian: Endian,
    forced_endian: Option<Endian>,
    env: &TypeEnv<'a>,
    ctx: &mut ParseCtx,
    depth: usize,
) -> (Vec<ParsedField>, u64, bool) {
    let body_endian = forced_endian.or(def.endian).unwrap_or(inherited_endian);
    let mut fields = Vec::new();
    let mut cursor_rel: u64 = 0;
    let mut extent: u64 = 0;
    let mut truncated = false;

    for fdef in &def.fields {
        if !ctx.claim_field() {
            truncated = true;
            fields.push(limit_field(fdef, base_abs.saturating_add(cursor_rel), body_endian));
            break;
        }
        let rel_start = fdef.offset.unwrap_or(cursor_rel);
        let abs_start = base_abs.saturating_add(rel_start);
        let field_endian = fdef.endian.unwrap_or(body_endian);
        let field = parse_field(
            fdef,
            abs_start,
            field_endian,
            env,
            ctx,
            depth,
            true,
        );
        let rel_end = rel_start.saturating_add(field.size);
        cursor_rel = rel_end;
        extent = extent.max(rel_end);
        if field.truncated {
            truncated = true;
        }
        fields.push(field);
    }
    (fields, extent, truncated)
}

fn limit_field(fdef: &FieldDef, offset: u64, endian: Endian) -> ParsedField {
    ParsedField {
        name: fdef.name.clone(),
        type_name: fdef.type_label(),
        offset,
        size: 0,
        endian,
        value: FieldValue::Invalid,
        display: "<field limit exceeded>".into(),
        reference: None,
        children: Vec::new(),
        error: Some(format!("field limit of {MAX_TOTAL_FIELDS} exceeded")),
        truncated: true,
    }
}

fn parse_field<'a>(
    fdef: &'a FieldDef,
    abs_start: u64,
    field_endian: Endian,
    env: &TypeEnv<'a>,
    ctx: &mut ParseCtx,
    depth: usize,
    claimed: bool,
) -> ParsedField {
    if !claimed && !ctx.claim_field() {
        return limit_field(fdef, abs_start, field_endian);
    }
    let count = fdef.array.unwrap_or(1).max(1);
    match &fdef.ty {
        TypeSpec::UInt(bits) => parse_scalar_array(
            fdef,
            ScalarKind::UInt(*bits),
            abs_start,
            field_endian,
            count,
            ctx,
        ),
        TypeSpec::Int(bits) => parse_scalar_array(
            fdef,
            ScalarKind::Int(*bits),
            abs_start,
            field_endian,
            count,
            ctx,
        ),
        TypeSpec::Float(bits) => parse_scalar_array(
            fdef,
            ScalarKind::Float(*bits),
            abs_start,
            field_endian,
            count,
            ctx,
        ),
        TypeSpec::Pointer(width) => parse_scalar_array(
            fdef,
            ScalarKind::Pointer(*width),
            abs_start,
            field_endian,
            count,
            ctx,
        ),
        TypeSpec::Named(name) => {
            let Some(nested) = env.lookup(name) else {
                return ParsedField {
                    name: fdef.name.clone(),
                    type_name: name.clone(),
                    offset: abs_start,
                    size: 0,
                    endian: field_endian,
                    value: FieldValue::Invalid,
                    display: format!("<unknown type {name}>"),
                    reference: None,
                    children: Vec::new(),
                    error: Some(format!("unknown structure type '{name}'")),
                    truncated: false,
                };
            };
            if depth + 1 > MAX_NESTING_DEPTH {
                return ParsedField {
                    name: fdef.name.clone(),
                    type_name: name.clone(),
                    offset: abs_start,
                    size: 0,
                    endian: field_endian,
                    value: FieldValue::Invalid,
                    display: "<nesting limit exceeded>".into(),
                    reference: None,
                    children: Vec::new(),
                    error: Some(format!(
                        "structure nesting exceeds limit of {MAX_NESTING_DEPTH}"
                    )),
                    truncated: true,
                };
            }
            if count == 1 {
                let (children, size, child_truncated) = parse_body(
                    nested,
                    abs_start,
                    field_endian,
                    fdef.endian,
                    env,
                    ctx,
                    depth + 1,
                );
                let visible_fields = children.len();
                ParsedField {
                    name: fdef.name.clone(),
                    type_name: nested.name.clone(),
                    offset: abs_start,
                    size,
                    endian: field_endian,
                    value: FieldValue::Struct,
                    display: format!("struct {} ({visible_fields} fields, {size} bytes)", nested.name),
                    reference: fdef.space.map(|space| StructureReference {
                        space,
                        target: abs_start,
                        resolved_offset: Some(abs_start),
                    }),
                    children,
                    error: None,
                    truncated: child_truncated,
                }
            } else {
                parse_nested_array(fdef, nested, abs_start, field_endian, count, env, ctx, depth)
            }
        }
    }
}

fn parse_scalar_array(
    fdef: &FieldDef,
    kind: ScalarKind,
    abs_start: u64,
    endian: Endian,
    count: usize,
    ctx: &mut ParseCtx,
) -> ParsedField {
    let elem_len = kind.byte_len();
    let elem_size = elem_len as u64;
    if count == 1 {
        return parse_scalar_field(
            fdef.name.clone(),
            kind,
            fdef.space,
            abs_start,
            endian,
            ctx,
        );
    }
    let mut errors = Vec::new();
    let legal_count = if count > MAX_ARRAY_ITEMS {
        errors.push(format!(
            "array length {count} exceeds limit of {MAX_ARRAY_ITEMS}; showing first {MAX_ARRAY_ITEMS}"
        ));
        MAX_ARRAY_ITEMS
    } else {
        count
    };
    let total_size = elem_size.checked_mul(count as u64).unwrap_or(u64::MAX);
    let mut children = Vec::with_capacity(legal_count);
    let mut truncated = count > MAX_ARRAY_ITEMS;
    let mut first_error = errors.first().cloned();
    for index in 0..legal_count {
        if !ctx.claim_field() {
            errors.push(format!("field limit of {MAX_TOTAL_FIELDS} exceeded"));
            truncated = true;
            break;
        }
        let elem_offset = abs_start.saturating_add(elem_size.saturating_mul(index as u64));
        let child = parse_scalar_field(
            format!("{}[{index}]", fdef.name),
            kind,
            fdef.space,
            elem_offset,
            endian,
            ctx,
        );
        if child.truncated {
            truncated = true;
        }
        if first_error.is_none() {
            first_error = child.error.clone();
        }
        children.push(child);
    }
    let summary = array_summary(&children);
    ParsedField {
        name: fdef.name.clone(),
        type_name: format!("{}[{count}]", kind.type_label()),
        offset: abs_start,
        size: total_size,
        endian,
        value: FieldValue::Array,
        display: summary,
        reference: None,
        children,
        error: if first_error.is_some() {
            first_error
        } else if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        },
        truncated,
    }
}

fn array_summary(children: &[ParsedField]) -> String {
    if children.is_empty() {
        return "[]".into();
    }
    let mut parts = Vec::new();
    for child in children.iter().take(8) {
        parts.push(child.display.clone());
    }
    if children.len() > 8 {
        parts.push(format!("… {} more", children.len() - 8));
    }
    format!("[{}]", parts.join(", "))
}

fn parse_scalar_field(
    name: String,
    kind: ScalarKind,
    space: Option<ReferenceSpace>,
    offset: u64,
    endian: Endian,
    ctx: &mut ParseCtx,
) -> ParsedField {
    let size = kind.byte_len() as u64;
    let type_name = kind.type_label();
    let Some(bytes) = ctx.read_exact(offset, size as usize) else {
        ctx.truncated = true;
        return ParsedField {
            name,
            type_name,
            offset,
            size,
            endian,
            value: FieldValue::Invalid,
            display: "<out of bounds>".into(),
            reference: None,
            children: Vec::new(),
            error: Some(format!(
                "out of bounds: {} byte(s) at {:#x} (file length {:#x})",
                size, offset, ctx.file_len
            )),
            truncated: true,
        };
    };
    let (value, display, reference) = match kind {
        ScalarKind::UInt(bits) => {
            let raw = read_unsigned(&bytes, endian);
            if let Some(space) = space {
                let resolved = (ctx.resolver)(space, raw);
                (
                    FieldValue::Pointer(raw),
                    format!("0x{raw:x}"),
                    Some(StructureReference {
                        space,
                        target: raw,
                        resolved_offset: resolved,
                    }),
                )
            } else {
                (
                    FieldValue::Unsigned(raw),
                    format_unsigned(raw, bits),
                    None,
                )
            }
        }
        ScalarKind::Int(bits) => {
            let raw = read_signed(&bytes, endian, bits);
            (FieldValue::Signed(raw), format!("{raw}"), None)
        }
        ScalarKind::Float(32) => {
            let mut array = [0u8; 4];
            array.copy_from_slice(&bytes);
            let value = match endian {
                Endian::Little => f32::from_le_bytes(array) as f64,
                Endian::Big => f32::from_be_bytes(array) as f64,
            };
            (FieldValue::Float(value), format_float(value), None)
        }
        ScalarKind::Float(_) => {
            let mut array = [0u8; 8];
            array.copy_from_slice(&bytes);
            let value = match endian {
                Endian::Little => f64::from_le_bytes(array),
                Endian::Big => f64::from_be_bytes(array),
            };
            (FieldValue::Float(value), format_float(value), None)
        }
        ScalarKind::Pointer(_) => {
            let raw = read_unsigned(&bytes, endian);
            let space = space.unwrap_or(ReferenceSpace::File);
            let resolved = (ctx.resolver)(space, raw);
            (
                FieldValue::Pointer(raw),
                format!("0x{raw:x}"),
                Some(StructureReference {
                    space,
                    target: raw,
                    resolved_offset: resolved,
                }),
            )
        }
    };
    ParsedField {
        name,
        type_name,
        offset,
        size,
        endian,
        value,
        display,
        reference,
        children: Vec::new(),
        error: None,
        truncated: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_nested_array<'a>(
    fdef: &'a FieldDef,
    nested: &'a StructureDef,
    abs_start: u64,
    field_endian: Endian,
    count: usize,
    env: &TypeEnv<'a>,
    ctx: &mut ParseCtx,
    depth: usize,
) -> ParsedField {
    let legal_count = if count > MAX_ARRAY_ITEMS {
        MAX_ARRAY_ITEMS
    } else {
        count
    };
    let mut children = Vec::with_capacity(legal_count);
    let mut cursor = abs_start;
    let mut total_size: u64 = 0;
    let mut truncated = count > MAX_ARRAY_ITEMS;
    let mut first_error = (count > MAX_ARRAY_ITEMS).then(|| {
        format!(
            "array length {count} exceeds limit of {MAX_ARRAY_ITEMS}; showing first {MAX_ARRAY_ITEMS}"
        )
    });
    for index in 0..legal_count {
        if !ctx.claim_field() {
            truncated = true;
            first_error.get_or_insert_with(|| format!("field limit of {MAX_TOTAL_FIELDS} exceeded"));
            break;
        }
        let (inner, size, child_truncated) = parse_body(
            nested,
            cursor,
            field_endian,
            fdef.endian,
            env,
            ctx,
            depth + 1,
        );
        if child_truncated {
            truncated = true;
        }
        if first_error.is_none() {
            first_error = inner.iter().find_map(|field| field.error.clone());
        }
        let elem_endian = fdef.endian.or(nested.endian).unwrap_or(field_endian);
        let elem = ParsedField {
            name: format!("{}[{index}]", fdef.name),
            type_name: nested.name.clone(),
            offset: cursor,
            size,
            endian: elem_endian,
            value: FieldValue::Struct,
            display: format!("struct {} ({size} bytes)", nested.name),
            reference: None,
            children: inner,
            error: None,
            truncated: child_truncated,
        };
        children.push(elem);
        total_size = total_size.saturating_add(size);
        cursor = cursor.saturating_add(size);
    }
    ParsedField {
        name: fdef.name.clone(),
        type_name: format!("{}[{count}]", nested.name),
        offset: abs_start,
        size: total_size,
        endian: field_endian,
        value: FieldValue::Array,
        display: format!("[struct {}; {count}]", nested.name),
        reference: fdef.space.map(|space| StructureReference {
            space,
            target: abs_start,
            resolved_offset: Some(abs_start),
        }),
        children,
        error: first_error,
        truncated,
    }
}

fn read_unsigned(bytes: &[u8], endian: Endian) -> u64 {
    let mut buffer = [0u8; 8];
    match endian {
        Endian::Little => {
            buffer[..bytes.len()].copy_from_slice(bytes);
            u64::from_le_bytes(buffer)
        }
        Endian::Big => {
            let start = 8 - bytes.len();
            buffer[start..].copy_from_slice(bytes);
            u64::from_be_bytes(buffer)
        }
    }
}

fn read_signed(bytes: &[u8], endian: Endian, bits: u16) -> i64 {
    let unsigned = read_unsigned(bytes, endian);
    if bits >= 64 {
        unsigned as i64
    } else {
        let shift = 64 - bits as u32;
        ((unsigned << shift) as i64) >> shift
    }
}

fn format_unsigned(value: u64, bits: u16) -> String {
    if bits >= 32 {
        format!("{value} (0x{value:x})")
    } else {
        format!("{value} (0x{value:0width$x})", width = (bits / 4) as usize)
    }
}

fn format_float(value: f64) -> String {
    if value.is_finite() {
        let text = format!("{value}");
        if text.contains('.') || text.contains('e') || text.contains('E') {
            text
        } else {
            format!("{text}.0")
        }
    } else {
        format!("{value}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn little_resolver() -> impl Fn(ReferenceSpace, u64) -> Option<u64> {
        |space, target| match space {
            ReferenceSpace::File => Some(target),
            _ => None,
        }
    }

    #[test]
    fn parses_simple_header_in_both_endians() {
        let little = parse_structure_json(
            r#"{
                "name": "Header",
                "endian": "little",
                "fields": [
                    {"name": "magic", "type": "u32"},
                    {"name": "version", "type": "u16"},
                    {"name": "count", "type": "u8"},
                    {"name": "ratio", "type": "f32"}
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(little.len(), 1);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x1234_5678u32.to_le_bytes());
        bytes.extend_from_slice(&7u16.to_le_bytes());
        bytes.push(3);
        bytes.extend_from_slice(&1.5f32.to_le_bytes());
        let parsed = parse_structure(&little[0], &bytes, 0, &little_resolver());
        assert!(!parsed.truncated);
        assert_eq!(parsed.size, 11);
        assert_eq!(parsed.fields[0].value, FieldValue::Unsigned(0x1234_5678));
        assert_eq!(parsed.fields[1].value, FieldValue::Unsigned(7));
        assert_eq!(parsed.fields[2].value, FieldValue::Unsigned(3));
        assert_eq!(parsed.fields[3].value, FieldValue::Float(1.5));

        let big = parse_structure_json(
            r#"{
                "name": "Header",
                "endian": "big",
                "fields": [
                    {"name": "magic", "type": "u32"},
                    {"name": "signed", "type": "i16"}
                ]
            }"#,
        )
        .unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        bytes.extend_from_slice(&(-2i16).to_be_bytes());
        let parsed = parse_structure(&big[0], &bytes, 0, &little_resolver());
        assert_eq!(parsed.fields[0].value, FieldValue::Unsigned(0x1234_5678));
        assert_eq!(parsed.fields[1].value, FieldValue::Signed(-2));
    }

    #[test]
    fn supports_explicit_offsets_and_per_field_endianness() {
        let defs = parse_structure_json(
            r#"{
                "name": "Mixed",
                "fields": [
                    {"name": "first", "type": "u16", "offset": 0, "endian": "big"},
                    {"name": "second", "type": "u16", "endian": "little"},
                    {"name": "redirect", "type": "u8", "offset": 6}
                ]
            }"#,
        )
        .unwrap();
        let mut bytes = vec![0u8; 8];
        bytes[0..2].copy_from_slice(&0x0102u16.to_be_bytes());
        bytes[2..4].copy_from_slice(&0x0304u16.to_le_bytes());
        bytes[6] = 0xAA;
        let parsed = parse_structure(&defs[0], &bytes, 0, &little_resolver());
        assert_eq!(parsed.fields[0].offset, 0);
        assert_eq!(parsed.fields[0].value, FieldValue::Unsigned(0x0102));
        assert_eq!(parsed.fields[1].offset, 2);
        assert_eq!(parsed.fields[1].value, FieldValue::Unsigned(0x0304));
        assert_eq!(parsed.fields[2].offset, 6);
        assert_eq!(parsed.fields[2].value, FieldValue::Unsigned(0xAA));
        // Field ranges drive hex-view highlighting and clip to the document.
        assert_eq!(parsed.fields[0].selection_range(8), Some((0, 2)));
        assert_eq!(parsed.fields[2].selection_range(8), Some((6, 7)));
        assert_eq!(parsed.fields[0].selection_range(1), Some((0, 1)));
        assert_eq!(parsed.fields[2].selection_range(6), None);
    }

    #[test]
    fn parses_arrays_of_scalars_and_nested_structures() {
        let defs = parse_structure_json(
            r#"{
                "name": "Image",
                "endian": "little",
                "structs": {
                    "Entry": {
                        "fields": [
                            {"name": "id", "type": "u8"},
                            {"name": "value", "type": "u16"}
                        ]
                    }
                },
                "fields": [
                    {"name": "magic", "type": "u32"},
                    {"name": "flags", "type": "u8[4]"},
                    {"name": "entries", "type": "Entry", "array": 2}
                ]
            }"#,
        )
        .unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        bytes.extend_from_slice(&[1, 2, 3, 4]);
        for (id, value) in [(0xA1u8, 0x1234u16), (0xB2, 0x5678)] {
            bytes.push(id);
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        let parsed = parse_structure(&defs[0], &bytes, 0, &little_resolver());
        assert_eq!(parsed.base_offset, 0);
        assert_eq!(parsed.fields.len(), 3);
        assert_eq!(parsed.fields[0].offset, 0);
        let flags = &parsed.fields[1];
        assert_eq!(flags.offset, 4);
        assert_eq!(flags.size, 4);
        assert_eq!(flags.children.len(), 4);
        assert_eq!(flags.children[3].offset, 7);
        assert_eq!(flags.children[3].value, FieldValue::Unsigned(4));
        let entries = &parsed.fields[2];
        assert_eq!(entries.offset, 8);
        assert_eq!(entries.size, 6);
        assert_eq!(entries.children.len(), 2);
        assert_eq!(entries.children[1].offset, 11);
        assert_eq!(entries.children[1].children[0].value, FieldValue::Unsigned(0xB2));
        assert_eq!(entries.children[1].children[1].value, FieldValue::Unsigned(0x5678));
        assert_eq!(parsed.size, 14);
    }

    #[test]
    fn resolves_pointer_references_and_reports_unresolved() {
        let defs = parse_structure_json(
            r#"{
                "name": "Ptrs",
                "endian": "little",
                "fields": [
                    {"name": "file_ptr", "type": "u32", "space": "file"},
                    {"name": "va_ptr", "type": "pointer", "width": 8, "space": "va"}
                ]
            }"#,
        )
        .unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x10u32.to_le_bytes());
        bytes.extend_from_slice(&0x2000u64.to_le_bytes());
        let parsed = parse_structure(&defs[0], &bytes, 0, &|space, target| match space {
            ReferenceSpace::File => Some(target),
            ReferenceSpace::Virtual if target == 0x2000 => Some(0x20),
            _ => None,
        });
        let file_ref = parsed.fields[0].reference.as_ref().unwrap();
        assert_eq!(file_ref.space, ReferenceSpace::File);
        assert_eq!(file_ref.resolved_offset, Some(0x10));
        let va_ref = parsed.fields[1].reference.as_ref().unwrap();
        assert_eq!(va_ref.space, ReferenceSpace::Virtual);
        assert_eq!(va_ref.target, 0x2000);
        assert_eq!(va_ref.resolved_offset, Some(0x20));
        assert_eq!(parsed.fields[1].value, FieldValue::Pointer(0x2000));
    }

    #[test]
    fn structures_past_eof_are_safe_and_marked_truncated() {
        let defs = parse_structure_json(
            r#"{
                "name": "Big",
                "fields": [
                    {"name": "header", "type": "u32"},
                    {"name": "tail", "type": "u16"},
                    {"name": "arr", "type": "u32[4]"}
                ]
            }"#,
        )
        .unwrap();
        let bytes = [0x01u8, 0x02, 0x03];
        let parsed = parse_structure(&defs[0], &bytes, 0, &little_resolver());
        assert!(parsed.truncated);
        assert_eq!(parsed.fields[0].value, FieldValue::Invalid);
        assert!(parsed.fields[0].truncated);
        assert!(parsed.fields[0].error.is_some());
        assert!(parsed.fields[1].truncated);
        assert_eq!(parsed.fields[2].children.len(), 4);
        assert!(parsed.fields[2].truncated);
        // JSON conversion must remain safe for truncated layouts.
        let json = parsed.to_json();
        assert_eq!(json["truncated"], true);
    }

    #[test]
    fn unknown_types_and_bad_definitions_are_errors() {
        let defs = parse_structure_json(
            r#"{
                "name": "Broken",
                "fields": [{"name": "x", "type": "Missing"}]
            }"#,
        )
        .unwrap();
        let parsed = parse_structure(&defs[0], &[0u8; 4], 0, &little_resolver());
        assert_eq!(parsed.fields[0].value, FieldValue::Invalid);
        assert!(parsed.fields[0].error.as_deref().unwrap().contains("unknown"));
        assert!(parse_structure_json(r#"{"fields":[{"name":"x","type":"u16","width":2}]}"#).is_err());
        assert!(parse_structure_json(r#"{"name":"A"}"#).is_err());
        assert!(parse_structure_json(
            r#"[{"name":"A","fields":[]},{"name":"A","fields":[]}]"#
        )
        .is_err());
    }

    #[test]
    fn definition_round_trips_through_canonical_json() {
        let defs = parse_structure_json(
            r#"{
                "name": "Packet",
                "endian": "big",
                "structs": {
                    "Inner": {"fields": [{"name": "id", "type": "u16"}]}
                },
                "fields": [
                    {"name": "magic", "type": "u8[4]", "offset": "0x2"},
                    {"name": "inner", "type": "Inner"},
                    {"name": "next", "type": "pointer", "width": 8, "space": "va"}
                ]
            }"#,
        )
        .unwrap();
        let value = defs[0].to_json_value();
        let round = parse_structure_document(&value).unwrap();
        assert_eq!(round, defs);
    }
}
