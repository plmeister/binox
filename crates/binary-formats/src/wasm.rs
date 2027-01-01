//! WebAssembly binary module parser: logical sections, type/import/function/
//! export sections, function bodies (locals + code ranges) and the custom
//! `name` section.

use std::collections::BTreeMap;

use super::{BinaryFormat, BinaryInfo, Import, Section, Symbol, SymbolKind};

const MAGIC: &[u8; 4] = b"\0asm";
const MAX_WASM_BYTES: u64 = 64 * 1024 * 1024;

/// A function signature from the type section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmFuncType {
    /// Value-type opcodes, in parameter order.
    pub params: Vec<u8>,
    /// Value-type opcodes, in result order.
    pub results: Vec<u8>,
}

/// Import/export external kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WasmExternalKind {
    Function,
    Table,
    Memory,
    Global,
    Tag,
}

impl WasmExternalKind {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Function),
            1 => Some(Self::Table),
            2 => Some(Self::Memory),
            3 => Some(Self::Global),
            4 => Some(Self::Tag),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Table => "table",
            Self::Memory => "memory",
            Self::Global => "global",
            Self::Tag => "tag",
        }
    }
}

/// One function in the module's function index space (imports first).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmFunction {
    pub index: u32,
    /// Name from the `name` section, or export name for unnamed defined exports.
    pub name: Option<String>,
    pub type_index: Option<u32>,
    pub imported: bool,
    /// File offset of the first instruction byte (after local declarations).
    pub code_offset: Option<u64>,
    /// Length of the instruction bytes (excludes locals and the body size field).
    pub code_size: Option<usize>,
    /// Local declaration groups `(count, value_type)`.
    pub locals: Vec<(u32, u8)>,
}

/// One export entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmExport {
    pub name: String,
    pub kind: WasmExternalKind,
    pub index: u32,
}

/// Parsed WebAssembly module details beyond the generic container view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WasmInfo {
    pub module_name: Option<String>,
    pub types: Vec<WasmFuncType>,
    pub functions: Vec<WasmFunction>,
    pub exports: Vec<WasmExport>,
    pub imported_function_count: usize,
}

pub fn looks_like_wasm(head: &[u8]) -> bool {
    head.len() >= 4 && &head[..4] == MAGIC
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn u8(&mut self) -> Result<u8, String> {
        let value = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "truncated wasm section".to_string())?;
        self.pos += 1;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let mut result = 0u32;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            if shift >= 32 && byte & 0x7F != 0 {
                return Err("wasm LEB128 overflow".into());
            }
            if shift < 32 {
                result |= ((byte & 0x7F) as u32) << shift;
            }
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift > 35 {
                return Err("wasm LEB128 is too long".into());
            }
        }
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "wasm section length overflow".to_string())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "truncated wasm section".to_string())?;
        self.pos = end;
        Ok(slice)
    }

    fn name(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        let raw = self.bytes(len)?;
        Ok(String::from_utf8_lossy(raw).into_owned())
    }

    fn limits(&mut self) -> Result<(), String> {
        let flags = self.u32()?;
        let _min = self.u32()?;
        if flags & 0x01 != 0 {
            let _max = self.u32()?;
        }
        if flags & !0x07 != 0 {
            return Err(format!("unsupported wasm limits flags 0x{flags:x}"));
        }
        Ok(())
    }
}

fn section_name(id: u8, custom_name: Option<&str>) -> String {
    match id {
        0 => format!("custom({})", custom_name.unwrap_or("")),
        1 => "type".into(),
        2 => "import".into(),
        3 => "function".into(),
        4 => "table".into(),
        5 => "memory".into(),
        6 => "global".into(),
        7 => "export".into(),
        8 => "start".into(),
        9 => "element".into(),
        10 => "code".into(),
        11 => "data".into(),
        12 => "data_count".into(),
        other => format!("unknown({other})"),
    }
}

/// Parse a wasm module. Returns `Ok(None)` when the header is not wasm magic.
pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    let head = read(0, len.min(64) as usize);
    if !looks_like_wasm(&head) {
        return Ok(None);
    }
    if len < 8 || head.len() < 8 {
        return Err("truncated wasm header".into());
    }
    if len > MAX_WASM_BYTES {
        return Err(format!("wasm module is too large ({len} bytes)"));
    }
    let bytes = read(0, len as usize);
    if bytes.len() < 8 || &bytes[..4] != MAGIC {
        return Ok(None);
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap_or([0; 4]));
    if version != 1 {
        return Err(format!("unsupported wasm binary version {version}"));
    }

    let mut sections = Vec::new();
    let mut imports = Vec::new();
    let mut types = Vec::new();
    let mut imported_function_types: Vec<u32> = Vec::new();
    let mut imported_function_names: Vec<String> = Vec::new();
    let mut function_types: Vec<u32> = Vec::new();
    let mut code_bodies: Vec<WasmCodeBody> = Vec::new();
    let mut exports = Vec::new();
    let mut names: BTreeMap<u32, String> = BTreeMap::new();
    let mut module_name = None;

    let mut pos = 8usize;
    while pos < bytes.len() {
        let id = bytes[pos];
        pos += 1;
        let mut size_reader = Reader::new(&bytes[pos..]);
        let size = size_reader.u32()? as usize;
        pos += size_reader.pos;
        let Some(payload_end) = pos.checked_add(size) else {
            return Err("wasm section length overflow".into());
        };
        if payload_end > bytes.len() {
            return Err("truncated wasm section".into());
        }
        let payload_start = pos;
        let payload = &bytes[payload_start..payload_end];
        let mut r = Reader::new(payload);
        let mut custom_name = None;
        if id == 0 {
            let name = r.name()?;
            if name == "name" {
                parse_name_section(&payload[r.pos..], &mut module_name, &mut names)?;
            }
            custom_name = Some(name);
            // The custom section payload includes the name string itself;
            // keep its full file range in the section table.
            r.pos = 0;
        } else {
            match id {
                1 => parse_type_section(&mut r, &mut types)?,
                2 => parse_import_section(
                    &mut r,
                    &mut imports,
                    &mut imported_function_types,
                    &mut imported_function_names,
                )?,
                3 => parse_function_section(&mut r, &mut function_types)?,
                7 => parse_export_section(&mut r, &mut exports)?,
                10 => parse_code_section(&mut r, payload_start, &mut code_bodies)?,
                _ => {}
            }
        }
        let label = section_name(id, custom_name.as_deref());
        sections.push(Section {
            name: label,
            offset: payload_start as u64,
            size: size as u64,
            address: payload_start as u64,
            executable: false,
            nobits: false,
        });
        pos = payload_end;
    }

    if code_bodies.len() != function_types.len() {
        return Err(format!(
            "wasm function section has {} entries but code section has {} bodies",
            function_types.len(),
            code_bodies.len()
        ));
    }

    let imported_count = imported_function_types.len();
    let mut functions = Vec::new();
    for (index, type_index) in imported_function_types.iter().enumerate() {
        functions.push(WasmFunction {
            index: index as u32,
            name: names
                .get(&(index as u32))
                .cloned()
                .or_else(|| imported_function_names.get(index).cloned()),
            type_index: Some(*type_index),
            imported: true,
            code_offset: None,
            code_size: None,
            locals: Vec::new(),
        });
    }
    let mut export_function_names: BTreeMap<u32, String> = BTreeMap::new();
    for export in &exports {
        if export.kind == WasmExternalKind::Function {
            export_function_names
                .entry(export.index)
                .or_insert_with(|| export.name.clone());
        }
    }
    for (defined_index, type_index) in function_types.iter().enumerate() {
        let index = (imported_count + defined_index) as u32;
        let body = &code_bodies[defined_index];
        let name = names
            .get(&index)
            .cloned()
            .or_else(|| export_function_names.get(&index).cloned());
        functions.push(WasmFunction {
            index,
            name,
            type_index: Some(*type_index),
            imported: false,
            code_offset: Some(body.code_offset),
            code_size: Some(body.code_size),
            locals: body.locals.clone(),
        });
    }

    let mut symbols: Vec<Symbol> = functions
        .iter()
        .filter(|function| !function.imported)
        .filter_map(|function| {
            let offset = function.code_offset?;
            let size = function.code_size?;
            let name = function
                .name
                .clone()
                .unwrap_or_else(|| format!("wasm_func_{}", function.index));
            Some(Symbol {
                name,
                address: offset,
                size: size as u64,
                kind: SymbolKind::Function,
            })
        })
        .collect();
    symbols.sort_by(|a, b| a.address.cmp(&b.address).then_with(|| a.name.cmp(&b.name)));
    imports.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.library.cmp(&b.library))
            .then_with(|| a.kind.cmp(&b.kind))
    });

    Ok(Some(BinaryInfo {
        format: BinaryFormat::Wasm,
        sections,
        image_base: 0,
        entry: None,
        little_endian: true,
        symbols,
        imports,
        clr: None,
        java: None,
        dex: None,
        apk: None,
        pdb: None,
        wasm: Some(WasmInfo {
            module_name,
            types,
            functions,
            exports,
            imported_function_count: imported_count,
        }),
        dwarf: None,
        go_pclntab: None,
    }))
}

struct WasmCodeBody {
    code_offset: u64,
    code_size: usize,
    locals: Vec<(u32, u8)>,
}

fn parse_type_section(r: &mut Reader<'_>, types: &mut Vec<WasmFuncType>) -> Result<(), String> {
    let count = r.u32()?;
    for _ in 0..count {
        let form = r.u8()?;
        if form != 0x60 {
            return Err(format!("unsupported wasm type form 0x{form:02x}"));
        }
        let param_count = r.u32()?;
        let mut params = Vec::new();
        for _ in 0..param_count {
            params.push(r.u8()?);
        }
        let result_count = r.u32()?;
        let mut results = Vec::new();
        for _ in 0..result_count {
            results.push(r.u8()?);
        }
        types.push(WasmFuncType { params, results });
    }
    if r.remaining() != 0 {
        return Err("trailing bytes in wasm type section".into());
    }
    Ok(())
}

fn parse_import_section(
    r: &mut Reader<'_>,
    imports: &mut Vec<Import>,
    imported_function_types: &mut Vec<u32>,
    imported_function_names: &mut Vec<String>,
) -> Result<(), String> {
    let count = r.u32()?;
    for _ in 0..count {
        let module = r.name()?;
        let field = r.name()?;
        let kind_byte = r.u8()?;
        let kind = WasmExternalKind::from_byte(kind_byte)
            .ok_or_else(|| format!("unknown wasm import kind {kind_byte}"))?;
        match kind {
            WasmExternalKind::Function => {
                let type_index = r.u32()?;
                imported_function_types.push(type_index);
                imported_function_names.push(field.clone());
                imports.push(Import {
                    name: field,
                    library: Some(module),
                    slot: None,
                    stub: None,
                    kind: SymbolKind::Function,
                });
            }
            WasmExternalKind::Table => {
                let _element_type = r.u8()?;
                r.limits()?;
                imports.push(Import {
                    name: field,
                    library: Some(module),
                    slot: None,
                    stub: None,
                    kind: SymbolKind::Other,
                });
            }
            WasmExternalKind::Memory => {
                r.limits()?;
                imports.push(Import {
                    name: field,
                    library: Some(module),
                    slot: None,
                    stub: None,
                    kind: SymbolKind::Other,
                });
            }
            WasmExternalKind::Global => {
                let _value_type = r.u8()?;
                let _mutable = r.u8()?;
                imports.push(Import {
                    name: field,
                    library: Some(module),
                    slot: None,
                    stub: None,
                    kind: SymbolKind::Object,
                });
            }
            WasmExternalKind::Tag => {
                let _attribute = r.u8()?;
                let _type_index = r.u32()?;
                imports.push(Import {
                    name: field,
                    library: Some(module),
                    slot: None,
                    stub: None,
                    kind: SymbolKind::Other,
                });
            }
        }
    }
    if r.remaining() != 0 {
        return Err("trailing bytes in wasm import section".into());
    }
    Ok(())
}

fn parse_function_section(r: &mut Reader<'_>, function_types: &mut Vec<u32>) -> Result<(), String> {
    let count = r.u32()?;
    for _ in 0..count {
        function_types.push(r.u32()?);
    }
    if r.remaining() != 0 {
        return Err("trailing bytes in wasm function section".into());
    }
    Ok(())
}

fn parse_export_section(r: &mut Reader<'_>, exports: &mut Vec<WasmExport>) -> Result<(), String> {
    let count = r.u32()?;
    for _ in 0..count {
        let name = r.name()?;
        let kind_byte = r.u8()?;
        let kind = WasmExternalKind::from_byte(kind_byte)
            .ok_or_else(|| format!("unknown wasm export kind {kind_byte}"))?;
        let index = r.u32()?;
        exports.push(WasmExport { name, kind, index });
    }
    if r.remaining() != 0 {
        return Err("trailing bytes in wasm export section".into());
    }
    Ok(())
}

fn parse_code_section(
    r: &mut Reader<'_>,
    payload_start: usize,
    bodies: &mut Vec<WasmCodeBody>,
) -> Result<(), String> {
    let count = r.u32()?;
    for _ in 0..count {
        let body_size = r.u32()? as usize;
        let body_start = r.pos;
        let body_end = body_start
            .checked_add(body_size)
            .filter(|&end| end <= r.bytes.len())
            .ok_or_else(|| "truncated wasm function body".to_string())?;
        let mut body = Reader::new(&r.bytes[body_start..body_end]);
        let local_groups = body.u32()? as usize;
        if local_groups > 1_000_000 {
            return Err("too many wasm local declaration groups".into());
        }
        let mut locals = Vec::new();
        for _ in 0..local_groups {
            let count = body.u32()?;
            let value_type = body.u8()?;
            locals.push((count, value_type));
        }
        let code_offset = (payload_start + body_start + body.pos) as u64;
        let code_size = body_size.saturating_sub(body.pos);
        bodies.push(WasmCodeBody {
            code_offset,
            code_size,
            locals,
        });
        r.pos = body_end;
    }
    if r.remaining() != 0 {
        return Err("trailing bytes in wasm code section".into());
    }
    Ok(())
}

fn parse_name_section(
    payload: &[u8],
    module_name: &mut Option<String>,
    names: &mut BTreeMap<u32, String>,
) -> Result<(), String> {
    let mut r = Reader::new(payload);
    while r.remaining() > 0 {
        let sub_id = r.u8()?;
        let sub_size = r.u32()? as usize;
        let sub_start = r.pos;
        let sub_end = sub_start
            .checked_add(sub_size)
            .filter(|&end| end <= r.bytes.len())
            .ok_or_else(|| "truncated wasm name subsection".to_string())?;
        let mut sub = Reader::new(&r.bytes[sub_start..sub_end]);
        match sub_id {
            0 => {
                *module_name = Some(sub.name()?);
            }
            1 => {
                let count = sub.u32()?;
                for _ in 0..count {
                    let index = sub.u32()?;
                    let name = sub.name()?;
                    names.insert(index, name);
                }
            }
            _ => {}
        }
        r.pos = sub_end;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_leb(bytes: &mut Vec<u8>, mut value: u32) {
        loop {
            let mut byte = (value & 0x7F) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            bytes.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn push_name(bytes: &mut Vec<u8>, text: &str) {
        push_leb(bytes, text.len() as u32);
        bytes.extend_from_slice(text.as_bytes());
    }

    fn push_section(bytes: &mut Vec<u8>, id: u8, payload: &[u8]) {
        bytes.push(id);
        push_leb(bytes, payload.len() as u32);
        bytes.extend_from_slice(payload);
    }

    fn sample_module() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&1u32.to_le_bytes());

        // One type: (i32, i32) -> i32.
        let mut types = Vec::new();
        push_leb(&mut types, 1);
        types.push(0x60);
        push_leb(&mut types, 2);
        types.extend_from_slice(&[0x7F, 0x7F]);
        push_leb(&mut types, 1);
        types.push(0x7F);
        push_section(&mut bytes, 1, &types);

        // Two imports: function `env.log` and immutable global `env.g`.
        let mut imports = Vec::new();
        push_leb(&mut imports, 2);
        push_name(&mut imports, "env");
        push_name(&mut imports, "log");
        imports.push(0);
        push_leb(&mut imports, 0);
        push_name(&mut imports, "env");
        push_name(&mut imports, "g");
        imports.push(3);
        imports.push(0x7F);
        imports.push(0);
        push_section(&mut bytes, 2, &imports);

        // Two defined functions, both of type 0.
        let mut funcs = Vec::new();
        push_leb(&mut funcs, 2);
        push_leb(&mut funcs, 0);
        push_leb(&mut funcs, 0);
        push_section(&mut bytes, 3, &funcs);

        // One memory, exported as `memory`; function 1 exported as `add`.
        let mut memory = Vec::new();
        push_leb(&mut memory, 1);
        memory.push(0);
        push_leb(&mut memory, 1);
        push_section(&mut bytes, 5, &memory);

        let mut exports = Vec::new();
        push_leb(&mut exports, 3);
        push_name(&mut exports, "add");
        exports.push(0);
        push_leb(&mut exports, 1);
        push_name(&mut exports, "memory");
        exports.push(2);
        push_leb(&mut exports, 0);
        push_name(&mut exports, "answer");
        exports.push(0);
        push_leb(&mut exports, 2);
        push_section(&mut bytes, 7, &exports);

        // Code: body 1 has one i32 local and `local.get 0; local.get 1; i32.add; end`;
        // body 2 has no locals and `i32.const 42; end`.
        let mut code = Vec::new();
        push_leb(&mut code, 2);
        let body1: [u8; 9] = [0x01, 0x01, 0x7F, 0x20, 0x00, 0x20, 0x01, 0x6A, 0x0B];
        push_leb(&mut code, body1.len() as u32);
        code.extend_from_slice(&body1);
        let body2: [u8; 4] = [0x00, 0x41, 0x2A, 0x0B];
        push_leb(&mut code, body2.len() as u32);
        code.extend_from_slice(&body2);
        push_section(&mut bytes, 10, &code);

        // Custom name section: module name "demo" and function 1 -> "add_named".
        let mut name_payload = Vec::new();
        let mut sub0 = Vec::new();
        push_name(&mut sub0, "demo");
        name_payload.push(0);
        push_leb(&mut name_payload, sub0.len() as u32);
        name_payload.extend_from_slice(&sub0);
        let mut sub1 = Vec::new();
        push_leb(&mut sub1, 1);
        push_leb(&mut sub1, 1);
        push_name(&mut sub1, "add_named");
        name_payload.push(1);
        push_leb(&mut name_payload, sub1.len() as u32);
        name_payload.extend_from_slice(&sub1);
        let mut custom = Vec::new();
        push_name(&mut custom, "name");
        custom.extend_from_slice(&name_payload);
        push_section(&mut bytes, 0, &custom);

        bytes
    }

    #[test]
    fn parses_sections_imports_exports_bodies_and_names() {
        let bytes = sample_module();
        let info = BinaryInfo::parse(&bytes).unwrap().unwrap();
        assert_eq!(info.format, BinaryFormat::Wasm);
        let names: Vec<_> = info.sections.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "type",
                "import",
                "function",
                "memory",
                "export",
                "code",
                "custom(name)"
            ]
        );
        assert!(info.sections.iter().all(|section| !section.executable));

        let wasm = info.wasm.as_ref().expect("wasm details");
        assert_eq!(wasm.module_name.as_deref(), Some("demo"));
        assert_eq!(wasm.types.len(), 1);
        assert_eq!(wasm.types[0].params, [0x7F, 0x7F]);
        assert_eq!(wasm.types[0].results, [0x7F]);
        assert_eq!(wasm.imported_function_count, 1);
        assert_eq!(wasm.functions.len(), 3);
        assert_eq!(wasm.functions[0].name.as_deref(), Some("log"));
        assert!(wasm.functions[0].imported);
        assert_eq!(wasm.functions[1].name.as_deref(), Some("add_named"));
        assert_eq!(wasm.functions[1].locals, [(1, 0x7F)]);
        // Function 2 has no name-section entry, so its export name is used.
        assert_eq!(wasm.functions[2].name.as_deref(), Some("answer"));

        assert_eq!(wasm.exports.len(), 3);
        assert_eq!(wasm.exports[0].name, "add");
        assert_eq!(wasm.exports[0].kind, WasmExternalKind::Function);
        assert_eq!(wasm.exports[1].kind, WasmExternalKind::Memory);
        assert_eq!(wasm.exports[2].name, "answer");

        let body1 = &wasm.functions[1];
        let offset1 = body1.code_offset.unwrap() as usize;
        assert_eq!(body1.code_size, Some(6));
        assert_eq!(
            &bytes[offset1..offset1 + 6],
            [0x20, 0x00, 0x20, 0x01, 0x6A, 0x0B]
        );
        let body2 = &wasm.functions[2];
        let offset2 = body2.code_offset.unwrap() as usize;
        assert_eq!(body2.code_size, Some(3));
        assert_eq!(&bytes[offset2..offset2 + 3], [0x41, 0x2A, 0x0B]);

        assert_eq!(info.imports.len(), 2);
        assert_eq!(info.imports[0].name, "g");
        assert_eq!(info.imports[0].library.as_deref(), Some("env"));
        assert_eq!(info.imports[0].kind, SymbolKind::Object);
        assert_eq!(info.imports[1].name, "log");
        assert_eq!(info.imports[1].kind, SymbolKind::Function);

        assert_eq!(info.symbols.len(), 2);
        assert_eq!(info.symbols[0].name, "add_named");
        assert_eq!(info.symbols[0].address, body1.code_offset.unwrap());
        assert_eq!(info.symbols[0].size, 6);
        assert_eq!(info.symbols[1].name, "answer");
    }

    #[test]
    fn rejects_unknown_wasm_version() {
        let bytes = b"\0asm\x02\0\0\0";
        let err = BinaryInfo::parse(bytes).unwrap_err();
        assert!(err.contains("version"), "{err}");
    }
}
