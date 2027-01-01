//! Android DEX parser: header, strings/types/protos/fields/methods, classes
//! and method bytecode (`code_item` instruction arrays).
//!
//! DEX files are fully bounds-checked and parsed into owned metadata so a
//! compressed APK entry can be inspected without requiring a contiguous file
//! range in the outer archive.

use std::collections::BTreeMap;

use inst_model::DexIndexKind;

use super::{BinaryFormat, BinaryInfo, Section, Symbol, SymbolKind};

const MAGIC_PREFIX: &[u8; 4] = b"dex\n";
const ENDIAN_CONSTANT: u32 = 0x1234_5678;
const REVERSE_ENDIAN_CONSTANT: u32 = 0x7856_3412;
const HEADER_SIZE: usize = 0x70;
const NO_INDEX: u32 = 0xFFFF_FFFF;
const MAX_DEX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TABLE_ITEMS: usize = 2_000_000;

/// Parsed proto (method signature shape).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DexProto {
    pub shorty: String,
    pub return_type: String,
    pub parameters: Vec<String>,
    pub descriptor: String,
}

/// One method defined by a class in the DEX file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DexMethod {
    /// `Class;->method(Params)Return` in DEX descriptor form.
    pub name: String,
    pub class_name: String,
    pub short_name: String,
    pub descriptor: String,
    pub access_flags: u32,
    /// File offset of the instruction code units within the DEX file.
    /// Zero when the method has no `code_item` (abstract or native).
    pub code_offset: u64,
    /// Raw little-endian 16-bit code units (`insns_size * 2` bytes).
    pub code: Vec<u8>,
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub parameters: Vec<String>,
    pub return_type: String,
}

impl DexMethod {
    pub fn has_code(&self) -> bool {
        !self.code.is_empty()
    }
}

/// One class definition and the indexes of its defined methods.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DexClass {
    pub name: String,
    pub access_flags: u32,
    pub superclass: Option<String>,
    pub interfaces: Vec<String>,
    pub source_file: Option<String>,
    /// Indexes into [`DexInfo::methods`].
    pub methods: Vec<usize>,
}

/// Parsed DEX metadata attached to a [`BinaryInfo`](super::BinaryInfo).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DexInfo {
    /// DEX format version digits (for example `"035"`).
    pub version: String,
    pub classes: Vec<DexClass>,
    pub methods: Vec<DexMethod>,
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub fields: Vec<String>,
    pub method_references: Vec<String>,
    pub protos: Vec<DexProto>,
    /// Unified metadata token -> display name, keyed by the token bases from
    /// [`DexIndexKind::token_base`].
    pub token_names: BTreeMap<u32, String>,
}

impl DexInfo {
    pub fn method_by_name(&self, name: &str) -> Option<&DexMethod> {
        self.methods.iter().find(|method| method.name == name)
    }
}

pub fn looks_like_dex(head: &[u8]) -> bool {
    head.len() >= 8
        && &head[..4] == MAGIC_PREFIX
        && head[4..7].iter().all(u8::is_ascii_digit)
        && head[7] == 0
}

pub fn looks_like_dex_prefix(head: &[u8]) -> bool {
    head.starts_with(MAGIC_PREFIX)
}

/// Parse a standalone DEX file into the common binary metadata view.
pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    let head = read(0, len.min(64) as usize);
    if !looks_like_dex(&head) {
        if looks_like_dex_prefix(&head) {
            return Err("truncated or malformed DEX magic".into());
        }
        return Ok(None);
    }
    if len > MAX_DEX_BYTES {
        return Err(format!("DEX file is too large ({len} bytes)"));
    }
    let bytes = read(0, len as usize);
    if bytes.len() < HEADER_SIZE {
        return Err("truncated DEX header".into());
    }
    let info = parse_dex(&bytes)?;
    let symbols = info
        .methods
        .iter()
        .filter(|method| method.has_code())
        .map(|method| Symbol {
            name: method.name.clone(),
            address: method.code_offset,
            size: method.code.len() as u64,
            kind: SymbolKind::Function,
        })
        .collect();
    let sections = info
        .methods
        .iter()
        .filter(|method| method.has_code())
        .map(|method| Section {
            name: method.name.clone(),
            offset: method.code_offset,
            size: method.code.len() as u64,
            address: 0,
            executable: true,
            nobits: false,
        })
        .collect();
    Ok(Some(BinaryInfo {
        format: BinaryFormat::Dex,
        sections,
        image_base: 0,
        entry: None,
        little_endian: true,
        symbols,
        imports: Vec::new(),
        clr: None,
        java: None,
        dex: Some(info),
        apk: None,
        pdb: None,
        wasm: None,
        dwarf: None,
        go_pclntab: None,
    }))
}

/// Parse an in-memory DEX image (standalone file or decompressed APK entry).
pub fn parse_dex(bytes: &[u8]) -> Result<DexInfo, String> {
    if bytes.len() < 8 {
        return Err("truncated DEX header".into());
    }
    if &bytes[..4] != MAGIC_PREFIX {
        return Err("not a DEX file".into());
    }
    if !bytes[4..7].iter().all(u8::is_ascii_digit) || bytes[7] != 0 {
        return Err("malformed DEX version/magic".into());
    }
    let version = String::from_utf8_lossy(&bytes[4..7]).into_owned();
    if bytes.len() < HEADER_SIZE {
        return Err("truncated DEX header".into());
    }
    if bytes.len() as u64 > MAX_DEX_BYTES {
        return Err(format!("DEX file is too large ({} bytes)", bytes.len()));
    }
    let file_size = read_u32_at(bytes, 0x20)? as usize;
    let header_size = read_u32_at(bytes, 0x24)? as usize;
    let endian_tag = read_u32_at(bytes, 0x28)?;
    if endian_tag == REVERSE_ENDIAN_CONSTANT {
        return Err("reverse-endian DEX files are not supported".into());
    }
    if endian_tag != ENDIAN_CONSTANT {
        return Err(format!("invalid DEX endian tag 0x{endian_tag:08X}"));
    }
    if header_size < HEADER_SIZE || header_size > bytes.len() {
        return Err(format!("invalid DEX header size {header_size}"));
    }
    if file_size < header_size || file_size > bytes.len() {
        return Err(format!(
            "DEX file_size {file_size} does not fit in {} bytes",
            bytes.len()
        ));
    }
    let image = &bytes[..file_size];

    let string_ids_size = table_len(image, 0x38)?;
    let string_ids_off = read_u32_at(image, 0x3C)? as usize;
    let type_ids_size = table_len(image, 0x40)?;
    let type_ids_off = read_u32_at(image, 0x44)? as usize;
    let proto_ids_size = table_len(image, 0x48)?;
    let proto_ids_off = read_u32_at(image, 0x4C)? as usize;
    let field_ids_size = table_len(image, 0x50)?;
    let field_ids_off = read_u32_at(image, 0x54)? as usize;
    let method_ids_size = table_len(image, 0x58)?;
    let method_ids_off = read_u32_at(image, 0x5C)? as usize;
    let class_defs_size = table_len(image, 0x60)?;
    let class_defs_off = read_u32_at(image, 0x64)? as usize;

    let strings = parse_strings(image, string_ids_size, string_ids_off)?;
    let types = parse_types(image, type_ids_size, type_ids_off, &strings)?;
    let protos = parse_protos(image, proto_ids_size, proto_ids_off, &strings, &types)?;
    let fields = parse_fields(image, field_ids_size, field_ids_off, &strings, &types)?;
    let method_references = parse_method_refs(
        image,
        method_ids_size,
        method_ids_off,
        &strings,
        &types,
        &protos,
    )?;

    let mut token_names = BTreeMap::new();
    for (index, value) in strings.iter().enumerate() {
        token_names.insert(DexIndexKind::String.token(index as u32), value.clone());
    }
    for (index, value) in types.iter().enumerate() {
        token_names.insert(DexIndexKind::Type.token(index as u32), value.clone());
    }
    for (index, value) in fields.iter().enumerate() {
        token_names.insert(DexIndexKind::Field.token(index as u32), value.clone());
    }
    for (index, value) in method_references.iter().enumerate() {
        token_names.insert(DexIndexKind::Method.token(index as u32), value.clone());
    }
    for (index, proto) in protos.iter().enumerate() {
        token_names.insert(
            DexIndexKind::Proto.token(index as u32),
            proto.descriptor.clone(),
        );
    }

    let (classes, methods) = parse_classes(
        image,
        class_defs_size,
        class_defs_off,
        &strings,
        &types,
        &protos,
        &method_references,
    )?;

    Ok(DexInfo {
        version,
        classes,
        methods,
        strings,
        types,
        fields,
        method_references,
        protos,
        token_names,
    })
}

fn read_u32_at(bytes: &[u8], at: usize) -> Result<u32, String> {
    super::read_u32(bytes, at, true).map_err(|err| format!("DEX: {err}"))
}

fn read_u16_at(bytes: &[u8], at: usize) -> Result<u16, String> {
    super::read_u16(bytes, at, true).map_err(|err| format!("DEX: {err}"))
}

fn table_len(bytes: &[u8], at: usize) -> Result<usize, String> {
    let size = read_u32_at(bytes, at)? as usize;
    if size > MAX_TABLE_ITEMS {
        return Err(format!("DEX table size {size} is too large"));
    }
    Ok(size)
}

fn table_range<'a>(
    bytes: &'a [u8],
    off: usize,
    count: usize,
    entry_size: usize,
    what: &str,
) -> Result<&'a [u8], String> {
    if count == 0 {
        return Ok(&[]);
    }
    let len = count
        .checked_mul(entry_size)
        .ok_or_else(|| format!("DEX {what} table size overflow"))?;
    let end = off
        .checked_add(len)
        .ok_or_else(|| format!("DEX {what} table offset overflow"))?;
    bytes
        .get(off..end)
        .ok_or_else(|| format!("DEX {what} table extends past end of file"))
}

fn checked_slice<'a>(
    bytes: &'a [u8],
    off: usize,
    len: usize,
    what: &str,
) -> Result<&'a [u8], String> {
    let end = off
        .checked_add(len)
        .ok_or_else(|| format!("DEX {what} length overflow"))?;
    bytes
        .get(off..end)
        .ok_or_else(|| format!("DEX {what} extends past end of file"))
}

fn parse_strings(bytes: &[u8], count: usize, off: usize) -> Result<Vec<String>, String> {
    let table = table_range(bytes, off, count, 4, "string_ids")?;
    let mut strings = Vec::with_capacity(count);
    for index in 0..count {
        let data_off = read_u32_at(table, index * 4)? as usize;
        let (_, start) = read_uleb128(bytes, data_off)?;
        if start > bytes.len() {
            return Err(format!(
                "DEX string_data at 0x{data_off:X} extends past end of file"
            ));
        }
        let tail = bytes.get(start..).ok_or_else(|| {
            format!(
                "DEX string_data at 0x{data_off:X} extends past end of file ({} bytes)",
                bytes.len()
            )
        })?;
        let end = tail
            .iter()
            .position(|&byte| byte == 0)
            .map(|len| start + len)
            .ok_or_else(|| format!("unterminated DEX string at 0x{data_off:X}"))?;
        strings.push(decode_mutf8(&bytes[start..end]));
    }
    Ok(strings)
}

fn string_at(strings: &[String], index: usize, what: &str) -> Result<String, String> {
    strings
        .get(index)
        .cloned()
        .ok_or_else(|| format!("DEX {what} references missing string index {index}"))
}

fn type_at(types: &[String], index: usize, what: &str) -> Result<String, String> {
    types
        .get(index)
        .cloned()
        .ok_or_else(|| format!("DEX {what} references missing type index {index}"))
}

fn parse_types(
    bytes: &[u8],
    count: usize,
    off: usize,
    strings: &[String],
) -> Result<Vec<String>, String> {
    let table = table_range(bytes, off, count, 4, "type_ids")?;
    let mut types = Vec::with_capacity(count);
    for index in 0..count {
        let descriptor_idx = read_u32_at(table, index * 4)? as usize;
        types.push(string_at(strings, descriptor_idx, "type descriptor")?);
    }
    Ok(types)
}

fn parse_type_list(bytes: &[u8], off: u32, types: &[String]) -> Result<Vec<String>, String> {
    if off == 0 || off == NO_INDEX {
        return Ok(Vec::new());
    }
    let off = off as usize;
    let size = read_u32_at(bytes, off)? as usize;
    if size > MAX_TABLE_ITEMS {
        return Err(format!("DEX type_list size {size} is too large"));
    }
    let table = table_range(bytes, off + 4, size, 2, "type_list")?;
    let mut out = Vec::with_capacity(size);
    for index in 0..size {
        let type_idx = read_u16_at(table, index * 2)? as usize;
        out.push(type_at(types, type_idx, "type_list entry")?);
    }
    Ok(out)
}

fn parse_protos(
    bytes: &[u8],
    count: usize,
    off: usize,
    strings: &[String],
    types: &[String],
) -> Result<Vec<DexProto>, String> {
    let table = table_range(bytes, off, count, 12, "proto_ids")?;
    let mut protos = Vec::with_capacity(count);
    for index in 0..count {
        let at = index * 12;
        let shorty = string_at(strings, read_u32_at(table, at)? as usize, "proto shorty")?;
        let return_type = type_at(types, read_u32_at(table, at + 4)? as usize, "proto return")?;
        let parameters = parse_type_list(bytes, read_u32_at(table, at + 8)?, types)?;
        let descriptor = format!("({}){return_type}", parameters.join(""));
        protos.push(DexProto {
            shorty,
            return_type,
            parameters,
            descriptor,
        });
    }
    Ok(protos)
}

fn parse_fields(
    bytes: &[u8],
    count: usize,
    off: usize,
    strings: &[String],
    types: &[String],
) -> Result<Vec<String>, String> {
    let table = table_range(bytes, off, count, 8, "field_ids")?;
    let mut fields = Vec::with_capacity(count);
    for index in 0..count {
        let at = index * 8;
        let class_name = type_at(types, read_u16_at(table, at)? as usize, "field class")?;
        let field_type = type_at(types, read_u16_at(table, at + 2)? as usize, "field type")?;
        let name = string_at(strings, read_u32_at(table, at + 4)? as usize, "field name")?;
        fields.push(format!("{class_name}->{name}:{field_type}"));
    }
    Ok(fields)
}

fn parse_method_refs(
    bytes: &[u8],
    count: usize,
    off: usize,
    strings: &[String],
    types: &[String],
    protos: &[DexProto],
) -> Result<Vec<String>, String> {
    let table = table_range(bytes, off, count, 8, "method_ids")?;
    let mut methods = Vec::with_capacity(count);
    for index in 0..count {
        let at = index * 8;
        let class_name = type_at(types, read_u16_at(table, at)? as usize, "method class")?;
        let proto_idx = read_u16_at(table, at + 2)? as usize;
        let proto = protos
            .get(proto_idx)
            .ok_or_else(|| format!("DEX method references missing proto index {proto_idx}"))?;
        let name = string_at(strings, read_u32_at(table, at + 4)? as usize, "method name")?;
        methods.push(format!("{class_name}->{name}{}", proto.descriptor));
    }
    Ok(methods)
}

#[allow(clippy::too_many_arguments)]
fn parse_classes(
    bytes: &[u8],
    count: usize,
    off: usize,
    strings: &[String],
    types: &[String],
    protos: &[DexProto],
    method_refs: &[String],
) -> Result<(Vec<DexClass>, Vec<DexMethod>), String> {
    let table = table_range(bytes, off, count, 32, "class_defs")?;
    let mut classes = Vec::with_capacity(count);
    let mut methods: Vec<DexMethod> = Vec::new();
    for index in 0..count {
        let at = index * 32;
        let class_idx = read_u32_at(table, at)? as usize;
        let access_flags = read_u32_at(table, at + 4)?;
        let superclass_idx = read_u32_at(table, at + 8)?;
        let interfaces_off = read_u32_at(table, at + 12)?;
        let source_file_idx = read_u32_at(table, at + 16)?;
        let class_data_off = read_u32_at(table, at + 24)?;
        let name = type_at(types, class_idx, "class_def")?;
        let superclass = if superclass_idx == NO_INDEX {
            None
        } else {
            Some(type_at(types, superclass_idx as usize, "superclass")?)
        };
        let interfaces = parse_type_list(bytes, interfaces_off, types)?;
        let source_file = if source_file_idx == NO_INDEX {
            None
        } else {
            Some(string_at(strings, source_file_idx as usize, "source file")?)
        };

        let mut class_methods = Vec::new();
        if class_data_off != 0 {
            let (defined, _) = parse_class_data(
                bytes,
                class_data_off as usize,
                &name,
                types,
                protos,
                method_refs,
                &mut methods,
            )?;
            class_methods = defined;
        }
        classes.push(DexClass {
            name,
            access_flags,
            superclass,
            interfaces,
            source_file,
            methods: class_methods,
        });
    }
    Ok((classes, methods))
}

fn parse_class_data(
    bytes: &[u8],
    off: usize,
    class_name: &str,
    types: &[String],
    protos: &[DexProto],
    method_refs: &[String],
    methods: &mut Vec<DexMethod>,
) -> Result<(Vec<usize>, usize), String> {
    let mut pos = off;
    let static_fields = read_uleb128(bytes, pos)?;
    pos = static_fields.1;
    let instance_fields = read_uleb128(bytes, pos)?;
    pos = instance_fields.1;
    let direct_methods = read_uleb128(bytes, pos)?;
    pos = direct_methods.1;
    let virtual_methods = read_uleb128(bytes, pos)?;
    pos = virtual_methods.1;
    for count in [static_fields.0, instance_fields.0] {
        if count > MAX_TABLE_ITEMS as u64 {
            return Err("DEX encoded field count is too large".into());
        }
        for _ in 0..count {
            let (_field_idx_diff, next) = read_uleb128(bytes, pos)?;
            let (_access_flags, next) = read_uleb128(bytes, next)?;
            pos = next;
        }
    }

    let mut method_indices = Vec::new();
    for count in [direct_methods.0, virtual_methods.0] {
        if count > MAX_TABLE_ITEMS as u64 {
            return Err("DEX encoded method count is too large".into());
        }
        let mut method_idx: u64 = 0;
        for _ in 0..count {
            let (diff, next) = read_uleb128(bytes, pos)?;
            method_idx = method_idx
                .checked_add(diff)
                .ok_or_else(|| "DEX encoded method index overflow".to_string())?;
            let (access_flags, next) = read_uleb128(bytes, next)?;
            let (code_off, next) = read_uleb128(bytes, next)?;
            pos = next;
            let method_idx = usize::try_from(method_idx)
                .map_err(|_| "DEX encoded method index is out of range".to_string())?;
            let reference = method_refs.get(method_idx).ok_or_else(|| {
                format!("DEX class_data references missing method index {method_idx}")
            })?;
            let (short_name, descriptor) = split_method_reference(reference);
            let (parameters, return_type) = descriptor_shape(&descriptor, protos);
            let _ = types;
            let (code_offset, code, registers_size, ins_size, outs_size) = if code_off != 0 {
                parse_code_item(bytes, code_off as usize)?
            } else {
                (0, Vec::new(), 0, 0, 0)
            };
            let method_slot = methods.len();
            methods.push(DexMethod {
                name: reference.clone(),
                class_name: class_name.to_string(),
                short_name,
                descriptor,
                access_flags: access_flags as u32,
                code_offset,
                code,
                registers_size,
                ins_size,
                outs_size,
                parameters,
                return_type,
            });
            method_indices.push(method_slot);
        }
    }
    Ok((method_indices, pos))
}

fn split_method_reference(reference: &str) -> (String, String) {
    if let Some((_, rest)) = reference.split_once("->") {
        let split = rest.find('(').unwrap_or(rest.len());
        let name = rest[..split].to_string();
        let descriptor = rest[split..].to_string();
        (name, descriptor)
    } else {
        (reference.to_string(), String::new())
    }
}

fn descriptor_shape(descriptor: &str, protos: &[DexProto]) -> (Vec<String>, String) {
    if let Some(proto) = protos.iter().find(|proto| proto.descriptor == descriptor) {
        return (proto.parameters.clone(), proto.return_type.clone());
    }
    (Vec::new(), String::new())
}

fn parse_code_item(bytes: &[u8], off: usize) -> Result<(u64, Vec<u8>, u16, u16, u16), String> {
    let header = checked_slice(bytes, off, 16, "code_item header")?;
    let registers_size = read_u16_at(header, 0)?;
    let ins_size = read_u16_at(header, 2)?;
    let outs_size = read_u16_at(header, 4)?;
    // tries_size at +6, debug_info_off at +8.
    let insns_size = read_u32_at(header, 12)? as usize;
    if insns_size > MAX_TABLE_ITEMS {
        return Err(format!(
            "DEX code_item insns_size {insns_size} is too large"
        ));
    }
    let byte_len = insns_size
        .checked_mul(2)
        .ok_or_else(|| "DEX code_item instruction size overflow".to_string())?;
    let insns_off = off
        .checked_add(16)
        .ok_or_else(|| "DEX code_item offset overflow".to_string())?;
    let code = checked_slice(bytes, insns_off, byte_len, "code_item insns")?.to_vec();
    Ok((insns_off as u64, code, registers_size, ins_size, outs_size))
}

fn read_uleb128(bytes: &[u8], start: usize) -> Result<(u64, usize), String> {
    let mut value = 0u64;
    let mut shift = 0u32;
    let mut pos = start;
    for _ in 0..5 {
        let byte = *bytes
            .get(pos)
            .ok_or_else(|| "truncated DEX uleb128".to_string())?;
        pos += 1;
        value |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, pos));
        }
        shift += 7;
    }
    Err("DEX uleb128 is too long".into())
}

fn decode_mutf8(raw: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    while i < raw.len() {
        let b0 = raw[i];
        if b0 == 0 {
            break;
        }
        if b0 < 0x80 {
            out.push(b0 as char);
            i += 1;
        } else if b0 & 0xE0 == 0xC0 && i + 1 < raw.len() {
            let b1 = raw[i + 1];
            let cp = (((b0 & 0x1F) as u32) << 6) | ((b1 & 0x3F) as u32);
            if b1 & 0xC0 == 0x80 {
                out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                i += 2;
            } else {
                out.push('\u{FFFD}');
                i += 1;
            }
        } else if b0 & 0xF0 == 0xE0 && i + 2 < raw.len() {
            let b1 = raw[i + 1];
            let b2 = raw[i + 2];
            if b1 & 0xC0 == 0x80 && b2 & 0xC0 == 0x80 {
                let cp = (((b0 & 0x0F) as u32) << 12)
                    | (((b1 & 0x3F) as u32) << 6)
                    | ((b2 & 0x3F) as u32);
                if (0xD800..=0xDBFF).contains(&cp) && i + 5 < raw.len() && raw[i + 3] & 0xF0 == 0xE0
                {
                    let c1 = raw[i + 4];
                    let c2 = raw[i + 5];
                    if c1 & 0xC0 == 0x80 && c2 & 0xC0 == 0x80 {
                        let low = (((raw[i + 3] & 0x0F) as u32) << 12)
                            | (((c1 & 0x3F) as u32) << 6)
                            | ((c2 & 0x3F) as u32);
                        if (0xDC00..=0xDFFF).contains(&low) {
                            let combined = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                            out.push(char::from_u32(combined).unwrap_or('\u{FFFD}'));
                            i += 6;
                            continue;
                        }
                    }
                }
                out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                i += 3;
            } else {
                out.push('\u{FFFD}');
                i += 1;
            }
        } else {
            out.push('\u{FFFD}');
            i += 1;
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[allow(dead_code)]
    struct Builder {
        strings: Vec<Vec<u8>>,
        types: Vec<u32>,
        protos: Vec<(u32, u32, u32)>,
        fields: Vec<(u16, u16, u32)>,
        methods: Vec<(u16, u16, u32)>,
        classes: Vec<ClassDef>,
    }

    #[allow(dead_code)]
    struct ClassDef {
        class_idx: u32,
        super_idx: u32,
        source_idx: u32,
        direct: Vec<(u32, u32, u32)>,
        virtual_: Vec<(u32, u32, u32)>,
    }

    impl Builder {
        fn new() -> Self {
            Self {
                strings: Vec::new(),
                types: Vec::new(),
                protos: Vec::new(),
                fields: Vec::new(),
                methods: Vec::new(),
                classes: Vec::new(),
            }
        }

        fn string(&mut self, text: &str) -> u32 {
            if let Some(index) = self
                .strings
                .iter()
                .position(|existing| existing == text.as_bytes())
            {
                return index as u32;
            }
            self.strings.push(text.as_bytes().to_vec());
            (self.strings.len() - 1) as u32
        }

        fn type_desc(&mut self, descriptor: &str) -> u32 {
            let string_idx = self.string(descriptor);
            if let Some(index) = self.types.iter().position(|&idx| idx == string_idx) {
                return index as u32;
            }
            self.types.push(string_idx);
            (self.types.len() - 1) as u32
        }

        fn proto(&mut self, shorty: &str, return_type: u32, params: &[u32]) -> u32 {
            let shorty_idx = self.string(shorty);
            self.protos
                .push((shorty_idx, return_type, params.len() as u32));
            (self.protos.len() - 1) as u32
        }

        fn method(&mut self, class: u16, proto: u16, name: &str) -> u32 {
            let name_idx = self.string(name);
            self.methods.push((class, proto, name_idx));
            (self.methods.len() - 1) as u32
        }
    }

    /// Build a small synthetic DEX with one class and two methods:
    /// `add(II)I` (a no-op + add-int + return) and `hello()Ljava/lang/String;`
    /// (const-string + return-object). All offsets are valid DEX structures.
    pub(crate) fn sample_dex() -> Vec<u8> {
        let mut b = Builder::new();
        let object = b.type_desc("Ljava/lang/Object;");
        let hello_class = b.type_desc("Lcom/example/Hello;");
        let string_type = b.type_desc("Ljava/lang/String;");
        let int_type = b.type_desc("I");
        let void_type = b.type_desc("V");
        let add_name = b.string("add");
        let _hello_name = b.string("hello");
        let source = b.string("Hello.java");
        let _ = add_name;

        let add_proto = b.proto("III", int_type, &[int_type, int_type]);
        // Rebuild proto shorty/params table manually through helper above only
        // stores a placeholder parameter count; patch parameters mapping below.
        let hello_proto = b.proto("()Ljava/lang/String;", string_type, &[]);
        let add_ref = b.method(hello_class as u16, add_proto as u16, "add");
        let hello_ref = b.method(hello_class as u16, hello_proto as u16, "hello");
        let const_string = b.string("Hello DEX");
        let _ = object;
        let _ = void_type;

        // Layout:
        // header (0x70), string_ids, type_ids, proto_ids, field_ids,
        // method_ids, class_defs, type_lists, string_data, code_items, data.
        let string_count = b.strings.len();
        let type_count = b.types.len();
        let proto_count = b.protos.len();
        let method_count = b.methods.len();
        let header_size = 0x70usize;
        let string_ids_off = header_size;
        let type_ids_off = string_ids_off + string_count * 4;
        let proto_ids_off = type_ids_off + type_count * 4;
        let field_ids_off = proto_ids_off + proto_count * 12;
        let method_ids_off = field_ids_off;
        let class_defs_off = method_ids_off + method_count * 8;
        let type_lists_off = class_defs_off + 32;
        // two type_lists: add has 2 params (4 + 2*2 = 8), hello none.
        let add_type_list_off = type_lists_off;
        let string_data_off = add_type_list_off + 8;
        let mut string_offsets = Vec::with_capacity(string_count);
        let mut cursor = string_data_off;
        for s in &b.strings {
            string_offsets.push(cursor);
            // uleb128 utf16 length + bytes + NUL
            let utf16_len = s.iter().filter(|&&c| c != 0).count();
            let mut tmp = Vec::new();
            encode_uleb128(utf16_len as u64, &mut tmp);
            cursor += tmp.len() + s.len() + 1;
        }
        let mut string_blob = Vec::new();
        for s in &b.strings {
            encode_uleb128(s.len() as u64, &mut string_blob);
            string_blob.extend_from_slice(s);
            string_blob.push(0);
        }
        assert_eq!(string_data_off + string_blob.len(), cursor);

        let code_off = align4(cursor);
        let add_code_units: [u16; 4] = [0x0000, 0x0090, 0x000f, 0x0011];
        // nop; add-int v0, v1, v2 (0x90); return v0 (0x0f); return-object v0 (0x11)
        let add_code = encode_code_units(&add_code_units);
        let hello_code_off = code_off + 16 + add_code.len();
        let hello_code = encode_code_units(&[0x001a, 0x0001, 0x0011]);
        let class_data_off = hello_code_off + 16 + hello_code.len();

        // class_data: static 0, instance 0, direct 0, virtual 2.
        let mut class_data = Vec::new();
        encode_uleb128(0, &mut class_data);
        encode_uleb128(0, &mut class_data);
        encode_uleb128(0, &mut class_data);
        encode_uleb128(2, &mut class_data);
        // virtual encoded methods: diff method_idx then access_flags then code_off
        encode_uleb128(add_ref as u64, &mut class_data);
        encode_uleb128(0x0009, &mut class_data); // public static
        encode_uleb128(code_off as u64, &mut class_data);
        encode_uleb128((hello_ref - add_ref) as u64, &mut class_data);
        encode_uleb128(0x0001, &mut class_data); // public
        encode_uleb128(hello_code_off as u64, &mut class_data);

        let file_size = align4(class_data_off + class_data.len());
        let mut out = vec![0u8; file_size];
        out[..8].copy_from_slice(b"dex\n035\0");
        let le32 = |out: &mut [u8], at: usize, value: u32| {
            out[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        le32(&mut out, 0x20, file_size as u32);
        le32(&mut out, 0x24, 0x70);
        le32(&mut out, 0x28, ENDIAN_CONSTANT);
        le32(&mut out, 0x38, string_count as u32);
        le32(&mut out, 0x3C, string_ids_off as u32);
        le32(&mut out, 0x40, type_count as u32);
        le32(&mut out, 0x44, type_ids_off as u32);
        le32(&mut out, 0x48, proto_count as u32);
        le32(&mut out, 0x4C, proto_ids_off as u32);
        le32(&mut out, 0x50, 0);
        le32(&mut out, 0x54, field_ids_off as u32);
        le32(&mut out, 0x58, method_count as u32);
        le32(&mut out, 0x5C, method_ids_off as u32);
        le32(&mut out, 0x60, 1);
        le32(&mut out, 0x64, class_defs_off as u32);
        le32(&mut out, 0x68, (file_size - class_data_off) as u32);
        le32(&mut out, 0x6C, class_data_off as u32);
        for (index, off) in string_offsets.iter().enumerate() {
            le32(&mut out, string_ids_off + index * 4, *off as u32);
        }
        for (index, string_idx) in b.types.iter().enumerate() {
            le32(&mut out, type_ids_off + index * 4, *string_idx);
        }
        // protos: add(II)I and hello()Ljava/lang/String;
        le32(&mut out, proto_ids_off, b.protos[0].0);
        le32(&mut out, proto_ids_off + 4, int_type);
        le32(&mut out, proto_ids_off + 8, add_type_list_off as u32);
        le32(&mut out, proto_ids_off + 12, b.protos[1].0);
        le32(&mut out, proto_ids_off + 16, string_type);
        le32(&mut out, proto_ids_off + 20, 0);
        // method_ids
        for (index, (class, proto, name)) in b.methods.iter().enumerate() {
            let at = method_ids_off + index * 8;
            out[at..at + 2].copy_from_slice(&class.to_le_bytes());
            out[at + 2..at + 4].copy_from_slice(&proto.to_le_bytes());
            le32(&mut out, at + 4, *name);
        }
        // class_defs
        le32(&mut out, class_defs_off, hello_class);
        le32(&mut out, class_defs_off + 4, 0x0001);
        le32(&mut out, class_defs_off + 8, object);
        le32(&mut out, class_defs_off + 12, 0);
        le32(&mut out, class_defs_off + 16, source);
        le32(&mut out, class_defs_off + 20, 0);
        le32(&mut out, class_defs_off + 24, class_data_off as u32);
        le32(&mut out, class_defs_off + 28, 0);
        // type list for add: size 2, I, I
        le32(&mut out, add_type_list_off, 2);
        out[add_type_list_off + 4..add_type_list_off + 6]
            .copy_from_slice(&(int_type as u16).to_le_bytes());
        out[add_type_list_off + 6..add_type_list_off + 8]
            .copy_from_slice(&(int_type as u16).to_le_bytes());
        out[string_data_off..string_data_off + string_blob.len()].copy_from_slice(&string_blob);
        write_code_item(&mut out, code_off, 4, 3, 0, 0, &add_code_units);
        write_code_item(
            &mut out,
            hello_code_off,
            2,
            0,
            1,
            0,
            &[0x001a, const_string as u16, 0x0011],
        );
        out[class_data_off..class_data_off + class_data.len()].copy_from_slice(&class_data);
        let _ = add_name;
        out
    }

    fn align4(value: usize) -> usize {
        (value + 3) & !3
    }

    fn encode_uleb128(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7F) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn encode_code_units(units: &[u16]) -> Vec<u8> {
        let mut out = Vec::with_capacity(units.len() * 2);
        for unit in units {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    fn write_code_item(
        out: &mut [u8],
        off: usize,
        registers: u16,
        ins: u16,
        outs: u16,
        tries: u16,
        units: &[u16],
    ) {
        out[off..off + 2].copy_from_slice(&registers.to_le_bytes());
        out[off + 2..off + 4].copy_from_slice(&ins.to_le_bytes());
        out[off + 4..off + 6].copy_from_slice(&outs.to_le_bytes());
        out[off + 6..off + 8].copy_from_slice(&tries.to_le_bytes());
        out[off + 8..off + 12].copy_from_slice(&0u32.to_le_bytes());
        out[off + 12..off + 16].copy_from_slice(&(units.len() as u32).to_le_bytes());
        let code = encode_code_units(units);
        out[off + 16..off + 16 + code.len()].copy_from_slice(&code);
    }

    #[test]
    fn parses_header_tables_classes_and_code() {
        let bytes = sample_dex();
        let info = parse_dex(&bytes).expect("parse dex");
        assert_eq!(info.version, "035");
        assert!(info.strings.iter().any(|s| s == "Hello DEX"));
        assert_eq!(info.types[1], "Lcom/example/Hello;");
        assert_eq!(info.classes.len(), 1);
        assert_eq!(info.classes[0].name, "Lcom/example/Hello;");
        assert_eq!(
            info.classes[0].superclass.as_deref(),
            Some("Ljava/lang/Object;")
        );
        assert_eq!(info.classes[0].source_file.as_deref(), Some("Hello.java"));
        assert_eq!(info.methods.len(), 2);
        let add = info
            .method_by_name("Lcom/example/Hello;->add(II)I")
            .expect("add");
        assert_eq!(add.registers_size, 4);
        assert_eq!(add.ins_size, 3);
        assert_eq!(add.parameters, vec!["I", "I"]);
        assert_eq!(add.return_type, "I");
        assert_eq!(
            add.code,
            encode_code_units(&[0x0000, 0x0090, 0x000f, 0x0011])
        );
        let hello = info
            .method_by_name("Lcom/example/Hello;->hello()Ljava/lang/String;")
            .expect("hello");
        assert_eq!(hello.code, encode_code_units(&[0x001a, 10, 0x0011]));
        assert!(
            info.token_names
                .contains_key(&DexIndexKind::Method.token(0))
        );
        assert!(info.token_names.values().any(|name| name == "Hello DEX"));
    }

    #[test]
    fn standalone_parse_reports_dex_format_and_symbols() {
        let bytes = sample_dex();
        let info = super::parse_file(bytes.len() as u64, &|off, len| {
            let start = (off as usize).min(bytes.len());
            let end = (start + len).min(bytes.len());
            bytes[start..end].to_vec()
        })
        .expect("parse")
        .expect("recognized");
        assert_eq!(info.format, BinaryFormat::Dex);
        assert_eq!(info.dex.as_ref().map(|dex| dex.methods.len()), Some(2));
        assert_eq!(info.symbols.len(), 2);
        assert!(info.sections.iter().all(|section| section.executable));
    }

    #[test]
    fn rejects_malformed_dex_without_panicking() {
        let bytes = sample_dex();
        for end in 0..bytes.len().min(200) {
            let truncated = &bytes[..end];
            assert!(
                parse_dex(truncated).is_err(),
                "len {end} unexpectedly parsed"
            );
        }
        let mut bad = bytes.clone();
        bad[0x28..0x2C].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse_dex(&bad).is_err());
        let mut reverse = bytes;
        reverse[0x28..0x2C].copy_from_slice(&REVERSE_ENDIAN_CONSTANT.to_le_bytes());
        assert!(parse_dex(&reverse).is_err());
    }
}
