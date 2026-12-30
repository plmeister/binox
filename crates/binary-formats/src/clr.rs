//! .NET/CLR metadata and IL method-body extraction from PE files.
//!
//! Parses the CLI header in the PE data directory, the metadata root with its
//! streams (`#~`/`#-`, `#Strings`) and the Module/TypeRef/TypeDef/Field/
//! MethodDef tables needed to enumerate methods, then reads each method's
//! tiny/fat header and IL byte stream.

use std::collections::BTreeMap;

use super::{Section, read_u16, read_u32, read_u64};

/// One managed method extracted from CLI metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClrMethod {
    /// Type-qualified name, e.g. `Program::Main` or `Ns.Type::Method`.
    pub name: String,
    /// MethodDef metadata token (`0x06000000 | rid`).
    pub token: u32,
    /// RVA of the method's tiny/fat body header.
    pub rva: u64,
    /// File offset of the IL byte stream (after the method header).
    pub il_offset: u64,
    /// Raw CIL instruction bytes.
    pub il: Vec<u8>,
}

/// Parsed CLI metadata for one PE image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClrInfo {
    pub methods: Vec<ClrMethod>,
    /// Resolvable metadata token names (MethodDef/MemberRef/TypeRef/TypeDef).
    pub token_names: BTreeMap<u32, String>,
}

impl ClrInfo {
    pub fn methods(&self) -> &[ClrMethod] {
        &self.methods
    }
}

/// Parse the CLR header/metadata of a PE image, if it has one.
pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    sections: &[Section],
) -> Result<Option<ClrInfo>, String> {
    let Some((cli_rva, _cli_size)) = pe_clr_directory(read) else {
        return Ok(None);
    };
    let Some(cli_offset) = rva_to_offset(sections, cli_rva) else {
        return Ok(None);
    };
    if cli_offset >= len {
        return Ok(None);
    }
    let cli = read(cli_offset, 72);
    if cli.len() < 72 {
        return Ok(None);
    }
    let metadata_rva = read_u32(&cli, 8, true)? as u64;
    let metadata_size = read_u32(&cli, 12, true)? as u64;
    let entry_point_token = read_u32(&cli, 20, true).ok();
    if metadata_rva == 0 || metadata_size == 0 {
        return Ok(None);
    }
    let Some(metadata_offset) = rva_to_offset(sections, metadata_rva) else {
        return Ok(None);
    };
    if metadata_offset >= len {
        return Ok(None);
    }
    let metadata_len = metadata_size.min(64 * 1024 * 1024) as usize;
    let metadata = read(metadata_offset, metadata_len);
    let info = parse_metadata(len, read, sections, &metadata, entry_point_token)?;
    Ok(Some(info))
}

/// Locate the CLI header (data directory entry 14) from PE headers.
fn pe_clr_directory(read: &dyn Fn(u64, usize) -> Vec<u8>) -> Option<(u64, u64)> {
    let dos = read(0, 0x40);
    if !super::pe::looks_like_mz(&dos) {
        return None;
    }
    let e_lfanew = read_u32(&dos, 0x3C, true).ok()? as u64;
    if read(e_lfanew, 4) != b"PE\0\0" {
        return None;
    }
    let coff_at = e_lfanew.checked_add(4)?;
    let coff = read(coff_at, 20);
    let optional_size = read_u16(&coff, 16, true).ok()? as u64;
    let optional_at = coff_at.checked_add(20)?;
    let optional = read(optional_at, optional_size as usize);
    let magic = read_u16(&optional, 0, true).ok()?;
    let (count_at, dirs_at) = match magic {
        0x10B => (92usize, 96usize),
        0x20B => (108usize, 112usize),
        _ => return None,
    };
    let count = read_u32(&optional, count_at, true).ok()? as usize;
    if count <= 14 {
        return None;
    }
    let entry = dirs_at.checked_add(14 * 8)?;
    let rva = read_u32(&optional, entry, true).ok()? as u64;
    let size = read_u32(&optional, entry + 4, true).ok()? as u64;
    (rva != 0 && size != 0).then_some((rva, size))
}

fn parse_metadata(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    sections: &[Section],
    root: &[u8],
    entry_point_token: Option<u32>,
) -> Result<ClrInfo, String> {
    if root.len() < 20 || read_u32(root, 0, true)? != 0x424A_5342 {
        return Err("not a CLI metadata root".into());
    }
    let version_len = read_u32(root, 12, true)? as usize;
    let version_end = 16usize
        .checked_add(version_len)
        .ok_or_else(|| "CLI metadata version length overflow".to_string())?;
    if version_end + 4 > root.len() {
        return Err("truncated CLI metadata version string".into());
    }
    let streams_at = (version_end + 3) & !3;
    if streams_at + 4 > root.len() {
        return Err("truncated CLI metadata stream header".into());
    }
    let stream_count = read_u16(root, streams_at + 2, true)? as usize;
    let mut pos = streams_at + 4;
    let mut tables: Option<&[u8]> = None;
    let mut strings: &[u8] = &[];
    for _ in 0..stream_count {
        if pos + 8 > root.len() {
            break;
        }
        let offset = read_u32(root, pos, true)? as usize;
        let size = read_u32(root, pos + 4, true)? as usize;
        let name_start = pos + 8;
        let Some(name_rel) = root[name_start..].iter().position(|&b| b == 0) else {
            break;
        };
        let name = String::from_utf8_lossy(&root[name_start..name_start + name_rel]).into_owned();
        // Stream names are padded to a 4-byte boundary.
        pos = name_start + ((name_rel + 1 + 3) & !3);
        let Some(end) = offset.checked_add(size) else {
            continue;
        };
        if offset >= root.len() {
            continue;
        }
        let stream = &root[offset..end.min(root.len())];
        match name.as_str() {
            "#~" | "#-" => tables = Some(stream),
            "#Strings" => strings = stream,
            _ => {}
        }
    }
    let Some(tables_stream) = tables else {
        return Err("CLI metadata has no table stream".into());
    };
    let mut info = parse_tables(len, read, sections, tables_stream, strings)?;
    // Entry point method and metadata names are already in token_names; keep
    // the entry token available through the MethodDef name.
    let _ = entry_point_token;
    // Stable method order by RVA (then token), matching execution layout.
    info.methods.sort_by_key(|method| (method.rva, method.token));
    Ok(info)
}

struct TableLayout {
    rows: [u32; 64],
    string_size: usize,
    guid_size: usize,
    blob_size: usize,
    pos: usize,
    field_index_size: usize,
    method_index_size: usize,
    param_index_size: usize,
    type_def_or_ref_size: usize,
    resolution_scope_size: usize,
    member_ref_parent_size: usize,
}

impl TableLayout {
    fn index_size(&self, table: usize) -> usize {
        if self.rows[table] >= 0x1_0000 { 4 } else { 2 }
    }
    fn coded_size(&self, tables: &[usize], bits: u32) -> usize {
        let max = tables
            .iter()
            .map(|&table| self.rows[table])
            .max()
            .unwrap_or(0);
        let threshold = 1u32 << (16 - bits);
        if max < threshold { 2 } else { 4 }
    }
    fn row_size(&self, table: usize) -> usize {
        match table {
            // Module: Generation + Name + Mvid + EncId + EncBaseId.
            0 => 2 + self.string_size + 3 * self.guid_size,
            // TypeRef: ResolutionScope + Name + Namespace.
            1 => self.resolution_scope_size + 2 * self.string_size,
            // TypeDef: Flags + Name + Namespace + Extends + FieldList + MethodList.
            2 => {
                4 + 2 * self.string_size
                    + self.type_def_or_ref_size
                    + self.field_index_size
                    + self.method_index_size
            }
            // FieldPtr: Field index.
            3 => self.field_index_size,
            // Field: Flags + Name + Signature.
            4 => 2 + self.string_size + self.blob_size,
            // MethodPtr: MethodDef index.
            5 => self.method_index_size,
            // MethodDef: RVA + ImplFlags + Flags + Name + Signature + ParamList.
            6 => {
                4 + 2
                    + 2
                    + self.string_size
                    + self.blob_size
                    + self.param_index_size
            }
            // ParamPtr: Param index.
            7 => self.param_index_size,
            // Param: Flags + Sequence + Name.
            8 => 2 + 2 + self.string_size,
            // InterfaceImpl: Class (TypeDef index) + Interface (TypeDefOrRef).
            9 => self.index_size(2) + self.type_def_or_ref_size,
            // MemberRef: Class (MemberRefParent) + Name + Signature.
            10 => self.member_ref_parent_size + self.string_size + self.blob_size,
            _ => 0,
        }
    }
}

fn parse_tables(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    sections: &[Section],
    tables: &[u8],
    strings: &[u8],
) -> Result<ClrInfo, String> {
    if tables.len() < 24 {
        return Err("truncated CLI table stream".into());
    }
    let heap_sizes = tables[6];
    let valid = read_u64(tables, 8, true)?;
    let mut pos = 24usize;
    let mut rows = [0u32; 64];
    for (bit, slot) in rows.iter_mut().enumerate() {
        if valid & (1u64 << bit) != 0 {
            if pos + 4 > tables.len() {
                return Err("truncated CLI row counts".into());
            }
            *slot = read_u32(tables, pos, true)?;
            pos += 4;
        }
    }
    let string_size = if heap_sizes & 1 != 0 { 4 } else { 2 };
    let guid_size = if heap_sizes & 2 != 0 { 4 } else { 2 };
    let blob_size = if heap_sizes & 4 != 0 { 4 } else { 2 };
    let index_size = |table: usize| if rows[table] >= 0x1_0000 { 4 } else { 2 };
    let coded_size = |tables_list: &[usize], bits: u32| {
        let max = tables_list
            .iter()
            .map(|&table| rows[table])
            .max()
            .unwrap_or(0);
        if max < (1u32 << (16 - bits)) { 2 } else { 4 }
    };
    let layout = TableLayout {
        rows,
        string_size,
        guid_size,
        blob_size,
        pos,
        field_index_size: index_size(4),
        method_index_size: index_size(6),
        param_index_size: index_size(8),
        type_def_or_ref_size: coded_size(&[2, 1, 27], 2),
        resolution_scope_size: coded_size(&[0, 26, 35, 1], 2),
        member_ref_parent_size: coded_size(&[2, 1, 26, 6, 27], 3),
    };
    let mut cursor = layout.pos;
    // Skip Module and TypeRef; remember their names for token maps.
    let mut type_ref_names: Vec<String> = Vec::new();
    for table in 0..6 {
        let count = layout.rows[table] as usize;
        let row_size = layout.row_size(table);
        if table == 1 {
            for _ in 0..count {
                let mut at = cursor;
                at += layout.resolution_scope_size;
                let name_idx = read_index(tables, at, layout.string_size)?;
                at += layout.string_size;
                let ns_idx = read_index(tables, at, layout.string_size)?;
                let name = heap_string(strings, name_idx);
                let ns = heap_string(strings, ns_idx);
                type_ref_names.push(if ns.is_empty() { name } else { format!("{ns}.{name}") });
                cursor += row_size;
            }
        } else if table == 2 {
            break;
        } else {
            if row_size > 0 && count > 0 {
                cursor = cursor
                    .checked_add(row_size.saturating_mul(count))
                    .ok_or_else(|| "CLI table offset overflow".to_string())?;
            }
            if row_size == 0 && count > 0 {
                return Err("unsupported pointer table in CLI metadata".into());
            }
        }
    }
    // TypeDef rows.
    let type_defs_count = layout.rows[2] as usize;
    let type_def_size = layout.row_size(2);
    let mut type_defs = Vec::with_capacity(type_defs_count);
    for _ in 0..type_defs_count {
        if cursor + type_def_size > tables.len() {
            return Err("truncated TypeDef table".into());
        }
        let mut at = cursor + 4;
        let name_idx = read_index(tables, at, layout.string_size)?;
        at += layout.string_size;
        let ns_idx = read_index(tables, at, layout.string_size)?;
        at += layout.string_size;
        at += layout.type_def_or_ref_size;
        at += layout.field_index_size;
        let method_list = read_index(tables, at, layout.method_index_size)?;
        type_defs.push(RawTypeDef {
            name: heap_string(strings, name_idx),
            namespace: heap_string(strings, ns_idx),
            method_list,
        });
        cursor += type_def_size;
    }
    // Skip Field table (table 4) before MethodDef (table 6). Table 3/4/5
    // were already handled by the loop above? The loop stopped at table 2
    // before emitting TypeDef; advance over tables 3..=5 now.
    for table in 3..6 {
        let count = layout.rows[table] as usize;
        let row_size = layout.row_size(table);
        if row_size == 0 && count > 0 {
            return Err("unsupported pointer table in CLI metadata".into());
        }
        cursor = cursor
            .checked_add(row_size.saturating_mul(count))
            .ok_or_else(|| "CLI table offset overflow".to_string())?;
    }
    // MethodDef rows.
    let method_count = layout.rows[6] as usize;
    let method_size = layout.row_size(6);
    let mut methods_raw = Vec::with_capacity(method_count);
    for _ in 0..method_count {
        if cursor + method_size > tables.len() {
            return Err("truncated MethodDef table".into());
        }
        let rva = read_u32(tables, cursor, true)? as u64;
        let mut at = cursor + 8;
        let name_idx = read_index(tables, at, layout.string_size)?;
        at += layout.string_size;
        at += layout.blob_size;
        let _param_list = read_index(tables, at, layout.param_index_size)?;
        methods_raw.push(RawMethodDef {
            name: heap_string(strings, name_idx),
            rva,
        });
        cursor += method_size;
    }

    let mut info = ClrInfo::default();
    for (type_idx, type_def) in type_defs.iter().enumerate() {
        let start = type_def.method_list.max(1) as usize;
        let end = type_defs
            .get(type_idx + 1)
            .map(|next| next.method_list.max(1) as usize)
            .unwrap_or(method_count + 1)
            .min(method_count + 1);
        let type_name = if type_def.namespace.is_empty() {
            type_def.name.clone()
        } else {
            format!("{}.{}", type_def.namespace, type_def.name)
        };
        for rid in start..end {
            let Some(raw) = methods_raw.get(rid - 1) else {
                continue;
            };
            let token = 0x0600_0000 | rid as u32;
            let full_name = format!("{type_name}::{}", raw.name);
            info.token_names.insert(token, full_name.clone());
            if raw.rva == 0 {
                continue;
            }
            let Some((il_offset, il)) = read_method_body(len, read, sections, raw.rva)? else {
                continue;
            };
            info.methods.push(ClrMethod {
                name: full_name,
                token,
                rva: raw.rva,
                il_offset,
                il,
            });
        }
    }
    // TypeRef tokens (TypeRef table is 0x01) used by MemberRef parents.
    for (index, name) in type_ref_names.iter().enumerate() {
        info.token_names.insert(0x0100_0000 | (index + 1) as u32, name.clone());
    }
    for (index, type_def) in type_defs.iter().enumerate() {
        let name = if type_def.namespace.is_empty() {
            type_def.name.clone()
        } else {
            format!("{}.{}", type_def.namespace, type_def.name)
        };
        info.token_names.insert(0x0200_0000 | (index + 1) as u32, name);
    }
    // MemberRef table (0x0A): external method/field references. Resolve the
    // declaring type from the MemberRefParent coded index where possible.
    for table in 7..10 {
        cursor = cursor
            .checked_add(layout.row_size(table).saturating_mul(layout.rows[table] as usize))
            .ok_or_else(|| "CLI table offset overflow".to_string())?;
    }
    let member_ref_count = layout.rows[10] as usize;
    let member_ref_size = layout.row_size(10);
    for rid in 1..=member_ref_count {
        if cursor + member_ref_size > tables.len() {
            break;
        }
        let class = read_index(tables, cursor, layout.member_ref_parent_size)?;
        let name_idx = read_index(tables, cursor + layout.member_ref_parent_size, layout.string_size)?;
        let name = heap_string(strings, name_idx);
        let tag = class & 0x07;
        let parent_rid = (class >> 3) as usize;
        let parent = match tag {
            0 => type_defs.get(parent_rid.saturating_sub(1)).map(|t| {
                if t.namespace.is_empty() {
                    t.name.clone()
                } else {
                    format!("{}.{}", t.namespace, t.name)
                }
            }),
            1 => type_ref_names.get(parent_rid.saturating_sub(1)).cloned(),
            3 => methods_raw.get(parent_rid.saturating_sub(1)).map(|m| m.name.clone()),
            _ => None,
        };
        let full = match parent {
            Some(parent) if !parent.is_empty() => format!("{parent}::{name}"),
            _ => name,
        };
        if !full.is_empty() {
            info.token_names.insert(0x0A00_0000 | rid as u32, full);
        }
        cursor += member_ref_size;
    }
    Ok(info)
}

struct RawTypeDef {
    name: String,
    namespace: String,
    method_list: u32,
}

struct RawMethodDef {
    name: String,
    rva: u64,
}

fn read_index(bytes: &[u8], at: usize, size: usize) -> Result<u32, String> {
    match size {
        2 => read_u16(bytes, at, true).map(u32::from),
        4 => read_u32(bytes, at, true),
        _ => Err("bad metadata index size".into()),
    }
}

fn heap_string(strings: &[u8], index: u32) -> String {
    let index = index as usize;
    if index >= strings.len() {
        return String::new();
    }
    let end = strings[index..]
        .iter()
        .position(|&b| b == 0)
        .map(|len| index + len)
        .unwrap_or(strings.len());
    String::from_utf8_lossy(&strings[index..end]).into_owned()
}

/// Read a method's tiny/fat header and return `(IL file offset, IL bytes)`.
fn read_method_body(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    sections: &[Section],
    rva: u64,
) -> Result<Option<(u64, Vec<u8>)>, String> {
    let Some(body_offset) = rva_to_offset(sections, rva) else {
        return Ok(None);
    };
    if body_offset >= len {
        return Ok(None);
    }
    let head = read(body_offset, 12);
    let Some(&first) = head.first() else {
        return Ok(None);
    };
    let (header_size, code_size) = match first & 0x03 {
        0x02 => (1usize, (first >> 2) as usize),
        0x03 => {
            if head.len() < 12 {
                return Ok(None);
            }
            let flags = read_u16(&head, 0, true)?;
            let header_size = ((flags >> 12) as usize * 4).max(12);
            let code_size = read_u32(&head, 4, true)? as usize;
            (header_size, code_size)
        }
        _ => return Ok(None),
    };
    if code_size == 0 || code_size > 64 * 1024 * 1024 {
        return Ok(None);
    }
    let il_offset = body_offset.saturating_add(header_size as u64);
    if il_offset >= len {
        return Ok(None);
    }
    let il = read(il_offset, code_size);
    if il.is_empty() {
        return Ok(None);
    }
    Ok(Some((il_offset, il)))
}

fn rva_to_offset(sections: &[Section], rva: u64) -> Option<u64> {
    sections.iter().find_map(|section| {
        if rva >= section.address && rva < section.address.saturating_add(section.size) {
            Some(section.offset + (rva - section.address))
        } else {
            None
        }
    })
}


#[cfg(test)]
mod tests {
    use super::*;

    fn push_stream_header(head: &mut Vec<u8>, offset: u32, size: u32, name: &str) {
        let start = head.len();
        head.extend_from_slice(&offset.to_le_bytes());
        head.extend_from_slice(&size.to_le_bytes());
        head.extend_from_slice(name.as_bytes());
        head.push(0);
        while (head.len() - start) % 4 != 0 {
            head.push(0);
        }
    }

    /// Build a metadata root with one TypeDef (`Program`), one MethodDef
    /// (`Main`) whose body is at RVA 0x2000, and one MemberRef (`Foo`).
    fn metadata_fixture() -> (Vec<u8>, Vec<Section>) {
        let version = b"v4.0.30319\0";
        let mut root = Vec::new();
        root.extend_from_slice(&0x424A_5342u32.to_le_bytes());
        root.extend_from_slice(&1u16.to_le_bytes());
        root.extend_from_slice(&1u16.to_le_bytes());
        root.extend_from_slice(&0u32.to_le_bytes());
        root.extend_from_slice(&(version.len() as u32).to_le_bytes());
        root.extend_from_slice(version);
        while root.len() < 28 {
            root.push(0);
        }
        root.extend_from_slice(&0u16.to_le_bytes()); // flags
        root.extend_from_slice(&2u16.to_le_bytes()); // streams
        assert_eq!(root.len(), 32);

        let mut tables = Vec::new();
        tables.extend_from_slice(&[0, 0, 0, 0]);
        tables.extend_from_slice(&[2, 0, 0, 1]); // major, minor, heap sizes, reserved
        let valid = (1u64 << 2) | (1u64 << 6) | (1u64 << 10);
        tables.extend_from_slice(&valid.to_le_bytes());
        tables.extend_from_slice(&0u64.to_le_bytes()); // sorted
        for _ in 0..3 {
            tables.extend_from_slice(&1u32.to_le_bytes());
        }
        // TypeDef: Flags, Name, Namespace, Extends, FieldList, MethodList.
        tables.extend_from_slice(&0x0010_0001u32.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes()); // Program
        tables.extend_from_slice(&0u16.to_le_bytes()); // namespace
        tables.extend_from_slice(&0u16.to_le_bytes()); // extends
        tables.extend_from_slice(&1u16.to_le_bytes()); // field list
        tables.extend_from_slice(&1u16.to_le_bytes()); // method list
        // MethodDef: RVA, ImplFlags, Flags, Name, Signature, ParamList.
        tables.extend_from_slice(&0x2000u32.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&9u16.to_le_bytes()); // Main
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        // MemberRef: Class (MemberRefParent tag 0 + TypeDef rid 1), Name, Sig.
        tables.extend_from_slice(&((1u16 << 3) | 0).to_le_bytes());
        tables.extend_from_slice(&14u16.to_le_bytes()); // Foo
        tables.extend_from_slice(&0u16.to_le_bytes());

        let strings = b"\0Program\0Main\0Foo\0";
        let tables_offset = 64u32;
        let strings_offset = tables_offset + tables.len() as u32;
        push_stream_header(&mut root, tables_offset, tables.len() as u32, "#~");
        push_stream_header(&mut root, strings_offset, strings.len() as u32, "#Strings");
        assert_eq!(root.len(), tables_offset as usize);
        root.extend_from_slice(&tables);
        root.extend_from_slice(strings);

        let sections = vec![Section {
            name: ".text".into(),
            offset: 0x200,
            size: 0x100,
            address: 0x2000,
            executable: true,
        }];
        (root, sections)
    }

    #[test]
    fn extracts_method_names_il_bodies_and_member_ref_names() {
        let (root, sections) = metadata_fixture();
        let mut file = vec![0u8; 0x300];
        // Tiny method header: 2 IL bytes; IL = ldc.i4.1; ret.
        file[0x200] = 0x0A;
        file[0x201] = 0x17;
        file[0x202] = 0x2A;
        let read = |offset: u64, len: usize| -> Vec<u8> {
            let start = offset as usize;
            if start >= file.len() {
                return Vec::new();
            }
            let end = start.saturating_add(len).min(file.len());
            file[start..end].to_vec()
        };
        let info = parse_metadata(file.len() as u64, &read, &sections, &root, None).unwrap();
        assert_eq!(info.methods.len(), 1);
        let method = &info.methods[0];
        assert_eq!(method.name, "Program::Main");
        assert_eq!(method.token, 0x0600_0001);
        assert_eq!(method.rva, 0x2000);
        assert_eq!(method.il_offset, 0x201);
        assert_eq!(method.il, [0x17, 0x2A]);
        assert_eq!(info.token_names.get(&0x0200_0001).map(String::as_str), Some("Program"));
        assert_eq!(
            info.token_names.get(&0x0600_0001).map(String::as_str),
            Some("Program::Main")
        );
        assert_eq!(
            info.token_names.get(&0x0A00_0001).map(String::as_str),
            Some("Program::Foo")
        );
    }

    #[test]
    fn rejects_non_cli_metadata_roots() {
        let sections = Vec::new();
        let read = |_, _| Vec::new();
        assert!(parse_metadata(0, &read, &sections, b"not metadata", None).is_err());
    }
}
