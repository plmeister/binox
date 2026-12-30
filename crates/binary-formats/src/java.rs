//! Java `.class` file parser: constant pool, methods and `Code` bytecode.
//!
//! Extracts each method's raw bytecode so JVM analysis can run per method
//! instead of decoding the class file header and constant pool as bytecode.

use std::collections::BTreeMap;

use super::{BinaryFormat, BinaryInfo, Section, Symbol, SymbolKind, read_u16, read_u32};

const MAGIC: u32 = 0xCAFE_BABE;
const MAX_CLASS_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JavaMethod {
    /// `ClassName::methodName`.
    pub name: String,
    /// File offset of the method's `Code` bytecode array.
    pub code_offset: u64,
    /// Raw JVM bytecode.
    pub code: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JavaInfo {
    pub class_name: String,
    pub methods: Vec<JavaMethod>,
    /// Constant-pool index -> resolved name (method/field refs, class/string).
    pub token_names: BTreeMap<u32, String>,
}

#[derive(Clone, Debug)]
enum CpEntry {
    Utf8(String),
    Class(u16),
    String(u16),
    FieldRef(u16, u16),
    MethodRef(u16, u16),
    InterfaceMethodRef(u16, u16),
    NameAndType(u16, u16),
    Other,
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn u8(&mut self) -> Result<u8, String> {
        let value = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "truncated class file".to_string())?;
        self.pos += 1;
        Ok(value)
    }
    fn u16(&mut self) -> Result<u16, String> {
        let value = read_u16(self.bytes, self.pos, false)?;
        self.pos += 2;
        Ok(value)
    }
    fn u32(&mut self) -> Result<u32, String> {
        let value = read_u32(self.bytes, self.pos, false)?;
        self.pos += 4;
        Ok(value)
    }
    fn u64(&mut self) -> Result<u64, String> {
        let value = super::read_u64(self.bytes, self.pos, false)?;
        self.pos += 8;
        Ok(value)
    }
    fn bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "class file length overflow".to_string())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "truncated class file".to_string())?;
        self.pos = end;
        Ok(slice)
    }
    fn skip(&mut self, len: usize) -> Result<(), String> {
        self.bytes(len).map(|_| ())
    }
}

pub fn looks_like_class(head: &[u8]) -> bool {
    // Java class major versions start at 45 (JDK 1.1); this also keeps a
    // universal Mach-O header (`CA FE BA BE` + nfat_arch) from matching.
    head.len() >= 8
        && read_u32(head, 0, false) == Ok(MAGIC)
        && read_u16(head, 6, false).is_ok_and(|major| major >= 45)
}

/// Parse a class file. Returns `Ok(None)` when the header is not a class file.
pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    let head = read(0, len.min(64) as usize);
    if !looks_like_class(&head) {
        return Ok(None);
    }
    if len < 10 || head.len() < 10 {
        return Err("truncated Java class header".into());
    }
    let bytes = read(0, len.min(MAX_CLASS_BYTES) as usize);
    let info = parse_class(&bytes)?;
    let class_name = info.class_name.clone();
    let symbols = info
        .methods
        .iter()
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
        .map(|method| Section {
            name: method.name.clone(),
            offset: method.code_offset,
            size: method.code.len() as u64,
            address: 0,
            executable: true,
        })
        .collect();
    let _ = class_name;
    Ok(Some(BinaryInfo {
        format: BinaryFormat::JavaClass,
        sections,
        image_base: 0,
        entry: None,
        little_endian: true,
        symbols,
        imports: Vec::new(),
        clr: None,
        java: Some(info),
        dex: None,
        apk: None,
        pdb: None,
        wasm: None,
        dwarf: None,
            go_pclntab: None,
    }))
}

fn parse_class(bytes: &[u8]) -> Result<JavaInfo, String> {
    let mut r = Reader::new(bytes);
    if r.u32()? != MAGIC {
        return Err("not a Java class file".into());
    }
    let _minor = r.u16()?;
    let _major = r.u16()?;
    let pool_count = r.u16()? as usize;
    let mut pool: Vec<CpEntry> = vec![CpEntry::Other; pool_count];
    let mut slot = 1usize;
    while slot < pool_count {
        let tag = r.u8()?;
        let entry = match tag {
            1 => {
                let len = r.u16()? as usize;
                let raw = r.bytes(len)?;
                CpEntry::Utf8(String::from_utf8_lossy(raw).into_owned())
            }
            3 | 4 => {
                r.skip(4)?;
                CpEntry::Other
            }
            5 | 6 => {
                r.skip(8)?;
                if slot + 1 < pool_count {
                    pool[slot + 1] = CpEntry::Other;
                }
                slot += 1;
                CpEntry::Other
            }
            7 => CpEntry::Class(r.u16()?),
            8 => CpEntry::String(r.u16()?),
            9 => CpEntry::FieldRef(r.u16()?, r.u16()?),
            10 => CpEntry::MethodRef(r.u16()?, r.u16()?),
            11 => CpEntry::InterfaceMethodRef(r.u16()?, r.u16()?),
            12 => CpEntry::NameAndType(r.u16()?, r.u16()?),
            15 => {
                r.skip(3)?;
                CpEntry::Other
            }
            16 => {
                r.skip(2)?;
                CpEntry::Other
            }
            17 | 18 => {
                r.skip(4)?;
                CpEntry::Other
            }
            19 | 20 => {
                r.skip(2)?;
                CpEntry::Other
            }
            other => return Err(format!("unsupported constant pool tag {other}")),
        };
        if slot < pool.len() {
            pool[slot] = entry;
        }
        slot += 1;
    }

    let utf8 = |index: u16| -> Option<String> {
        match pool.get(index as usize) {
            Some(CpEntry::Utf8(text)) => Some(text.clone()),
            _ => None,
        }
    };
    let class_name_at = |index: u16| -> Option<String> {
        match pool.get(index as usize) {
            Some(CpEntry::Class(name)) => utf8(*name),
            _ => None,
        }
    };
    let mut token_names: BTreeMap<u32, String> = BTreeMap::new();
    for (index, entry) in pool.iter().enumerate() {
        if index == 0 {
            continue;
        }
        let name = match entry {
            CpEntry::Class(name) => utf8(*name),
            CpEntry::String(text) => utf8(*text),
            CpEntry::FieldRef(class, nat) | CpEntry::MethodRef(class, nat) | CpEntry::InterfaceMethodRef(class, nat) => {
                let class_name = class_name_at(*class);
                let member = match pool.get(*nat as usize) {
                    Some(CpEntry::NameAndType(name, _)) => utf8(*name),
                    _ => None,
                };
                match (class_name, member) {
                    (Some(c), Some(m)) => Some(format!("{c}::{m}")),
                    (None, Some(m)) => Some(m),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(name) = name {
            token_names.insert(index as u32, name);
        }
    }

    let _access = r.u16()?;
    let this_class = r.u16()?;
    let _super_class = r.u16()?;
    let class_name = class_name_at(this_class).unwrap_or_default();
    let interface_count = r.u16()? as usize;
    r.skip(interface_count * 2)?;
    let field_count = r.u16()? as usize;
    for _ in 0..field_count {
        r.skip(6)?; // access, name, descriptor
        let attributes = r.u16()? as usize;
        for _ in 0..attributes {
            let _name = r.u16()?;
            let len = r.u32()? as usize;
            r.skip(len)?;
        }
    }
    let method_count = r.u16()? as usize;
    let mut methods = Vec::new();
    for _ in 0..method_count {
        let _access = r.u16()?;
        let name_index = r.u16()?;
        let _descriptor = r.u16()?;
        let method_name = utf8(name_index).unwrap_or_else(|| format!("method_{name_index}"));
        let full_name = if class_name.is_empty() {
            method_name
        } else {
            format!("{class_name}::{method_name}")
        };
        let attributes = r.u16()? as usize;
        for _ in 0..attributes {
            let attr_name_index = r.u16()?;
            let attr_len = r.u32()? as usize;
            let attr_start = r.pos;
            let attr_name = utf8(attr_name_index).unwrap_or_default();
            if attr_name == "Code" && attr_len >= 8 {
                let _max_stack = r.u16()?;
                let _max_locals = r.u16()?;
                let code_len = r.u32()? as usize;
                let code_offset = r.pos as u64;
                let code = r.bytes(code_len)?.to_vec();
                methods.push(JavaMethod {
                    name: full_name.clone(),
                    code_offset,
                    code,
                });
                // Skip the rest of the Code attribute (exception table and
                // nested attributes).
                r.pos = attr_start
                    .checked_add(attr_len)
                    .ok_or_else(|| "class attribute overflow".to_string())?;
                if r.pos > bytes.len() {
                    return Err("truncated Code attribute".into());
                }
            } else {
                r.pos = attr_start
                    .checked_add(attr_len)
                    .ok_or_else(|| "class attribute overflow".to_string())?;
                if r.pos > bytes.len() {
                    return Err("truncated method attribute".into());
                }
            }
        }
    }
    Ok(JavaInfo {
        class_name,
        methods,
        token_names,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BinaryInfo;

    fn push_u16(bytes: &mut Vec<u8>, value: u16) {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    fn push_u32(bytes: &mut Vec<u8>, value: u32) {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    fn utf8(bytes: &mut Vec<u8>, text: &str) {
        bytes.push(1);
        push_u16(bytes, text.len() as u16);
        bytes.extend_from_slice(text.as_bytes());
    }

    /// One class `Sample` with one static method `foo` whose `Code` attribute
    /// is `iconst_0; invokestatic #13; ireturn`.
    fn sample_class() -> Vec<u8> {
        let mut bytes = Vec::new();
        push_u32(&mut bytes, 0xCAFE_BABE);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 52);
        push_u16(&mut bytes, 14);
        utf8(&mut bytes, "Sample"); // #1
        bytes.extend_from_slice(&[7, 0, 1]); // #2 Class #1
        utf8(&mut bytes, "java/lang/Object"); // #3
        bytes.extend_from_slice(&[7, 0, 3]); // #4 Class #3
        utf8(&mut bytes, "foo"); // #5
        utf8(&mut bytes, "()I"); // #6
        utf8(&mut bytes, "Code"); // #7
        utf8(&mut bytes, "Target"); // #8
        bytes.extend_from_slice(&[7, 0, 8]); // #9 Class #8
        utf8(&mut bytes, "bar"); // #10
        utf8(&mut bytes, "()V"); // #11
        bytes.extend_from_slice(&[12, 0, 10, 0, 11]); // #12 NameAndType
        bytes.extend_from_slice(&[10, 0, 9, 0, 12]); // #13 MethodRef

        push_u16(&mut bytes, 0x0021); // access
        push_u16(&mut bytes, 2); // this_class
        push_u16(&mut bytes, 4); // super_class
        push_u16(&mut bytes, 0); // interfaces
        push_u16(&mut bytes, 0); // fields
        push_u16(&mut bytes, 1); // methods
        push_u16(&mut bytes, 0x0009); // method access
        push_u16(&mut bytes, 5); // name foo
        push_u16(&mut bytes, 6); // descriptor ()I
        push_u16(&mut bytes, 1); // attributes
        push_u16(&mut bytes, 7); // Code
        let code = [0x03u8, 0xB8, 0x00, 0x0D, 0xAC];
        push_u32(&mut bytes, 12 + code.len() as u32);
        push_u16(&mut bytes, 1); // max_stack
        push_u16(&mut bytes, 0); // max_locals
        push_u32(&mut bytes, code.len() as u32);
        bytes.extend_from_slice(&code);
        push_u16(&mut bytes, 0); // exception table
        push_u16(&mut bytes, 0); // nested attributes
        push_u16(&mut bytes, 0); // class attributes
        bytes
    }

    #[test]
    fn parses_class_method_code_and_constant_pool_names() {
        let bytes = sample_class();
        let info = BinaryInfo::parse(&bytes).unwrap().unwrap();
        assert_eq!(info.format, BinaryFormat::JavaClass);
        let java = info.java.expect("java info");
        assert_eq!(java.class_name, "Sample");
        assert_eq!(java.methods.len(), 1);
        let method = &java.methods[0];
        assert_eq!(method.name, "Sample::foo");
        assert_eq!(method.code, [0x03, 0xB8, 0x00, 0x0D, 0xAC]);
        assert_eq!(method.code_offset, 131);
        assert_eq!(java.token_names.get(&13).map(String::as_str), Some("Target::bar"));
        assert_eq!(info.symbols.len(), 1);
        assert_eq!(info.symbols[0].name, "Sample::foo");
        assert_eq!(info.symbols[0].address, method.code_offset);
        assert_eq!(info.sections.len(), 1);
        assert!(info.sections[0].executable);
    }

    #[test]
    fn non_class_bytes_are_ignored() {
        assert!(!looks_like_class(b"NOTCLASS"));
        assert!(parse_file(8, &|_, _| b"NOTCLASS".to_vec()).unwrap().is_none());
    }
}
