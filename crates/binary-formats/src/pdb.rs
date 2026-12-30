//! PDB debug-information parsing: portable PDB (ECMA-335 metadata with a
//! `#Pdb` stream) and native Windows PDB (MSF 7.00 container / DBI stream /
//! CodeView symbol records).
//!
//! Portable PDBs expose source documents and sequence points (IL offset ->
//! file/line/column). Native PDBs expose section headers and public/global
//! symbols (`S_PUB32`, `S_GPROC32`/`S_LPROC32`, `S_GDATA32`/`S_LDATA32`,
//! `S_GTHREAD32`/`S_LTHREAD32`) mapped to image RVAs.

use std::io::Read;

use super::{BinaryFormat, BinaryInfo, Section, Symbol, SymbolKind, c_string, read_u16, read_u32, read_u64};

const MSF_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
const MAX_PDB_BYTES: u64 = 64 * 1024 * 1024;
const MAX_STREAMS: usize = 1_000_000;
const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// Which debug container layout a `PdbInfo` came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PdbKind {
    Portable,
    Native,
}

/// One source document from a portable PDB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceDocument {
    pub path: String,
    /// GUID heap index of the hash algorithm (0 if absent).
    pub hash_algorithm: u32,
    pub hash: Vec<u8>,
    /// GUID heap index of the source language (0 if absent).
    pub language: u32,
}

/// One IL-offset -> source-range mapping from a portable PDB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequencePoint {
    pub il_offset: u32,
    /// 1-based source document row (0 if unknown).
    pub document: u32,
    pub start_line: u32,
    pub start_column: u32,
    pub end_line: u32,
    pub end_column: u32,
    pub hidden: bool,
}

/// Debug information for one metadata method row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MethodDebugInfo {
    /// 1-based MethodDef row index (matches portable PDB row order).
    pub method_index: u32,
    /// 1-based source document row, or 0 when points span documents.
    pub document: u32,
    pub points: Vec<SequencePoint>,
}

/// Parsed debug metadata attached to a `BinaryInfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdbInfo {
    pub kind: PdbKind,
    pub documents: Vec<SourceDocument>,
    pub methods: Vec<MethodDebugInfo>,
    /// Section headers from a native PDB's DBI optional debug header. The
    /// `offset` is not a PDB file offset (there is no code in a PDB); only
    /// `name`, `address` (RVA) and `size` are meaningful.
    pub sections: Vec<Section>,
}

impl PdbInfo {
    /// Resolve a 1-based document row to its path.
    pub fn document_path(&self, row: u32) -> Option<&str> {
        if row == 0 {
            return None;
        }
        self.documents
            .get(row as usize - 1)
            .map(|document| document.path.as_str())
    }

    /// Look up debug info by 1-based MethodDef row.
    pub fn method_info(&self, method_index: u32) -> Option<&MethodDebugInfo> {
        self.methods
            .iter()
            .find(|method| method.method_index == method_index)
    }
}

pub fn looks_like_native(head: &[u8]) -> bool {
    head.starts_with(MSF_MAGIC)
}

pub fn looks_like_portable(head: &[u8]) -> bool {
    head.starts_with(b"BSJB")
}

/// Detect and parse either PDB flavour. Returns `Ok(None)` when an `BSJB` header
/// is not actually a portable PDB (for example a raw CLI metadata root).
pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    let head = read(0, len.min(64) as usize);
    if looks_like_native(&head) {
        return parse_native(len, read);
    }
    if looks_like_portable(&head) {
        return parse_portable(len, read);
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Portable PDB
// ---------------------------------------------------------------------------

struct PortableStream {
    name: String,
    offset: usize,
    size: usize,
}

fn parse_portable(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    let total = len.min(MAX_PDB_BYTES) as usize;
    if total < 20 {
        return Ok(None);
    }
    let buf = read(0, total);
    let Some(info) = parse_portable_bytes(&buf)? else {
        return Ok(None);
    };
    Ok(Some(BinaryInfo {
        format: BinaryFormat::PortablePdb,
        sections: Vec::new(),
        image_base: 0,
        entry: None,
        little_endian: true,
        symbols: Vec::new(),
        imports: Vec::new(),
        clr: None,
        java: None,
        dex: None,
        apk: None,
        pdb: Some(info),
        wasm: None,
        dwarf: None,
            go_pclntab: None,
    }))
}

/// Parse a standalone portable PDB image (metadata root `BSJB`, `#Pdb` stream).
fn parse_portable_bytes(buf: &[u8]) -> Result<Option<PdbInfo>, String> {
    if buf.len() < 20 || read_u32(buf, 0, true)? != 0x424A_5342 {
        return Ok(None);
    }
    let version_len = read_u32(buf, 12, true)? as usize;
    let version_end = 16usize
        .checked_add(version_len)
        .ok_or_else(|| "portable PDB version length overflow".to_string())?;
    if version_end + 4 > buf.len() {
        return Err("truncated portable PDB metadata root".into());
    }
    let streams_at = (version_end + 3) & !3;
    if streams_at + 4 > buf.len() {
        return Err("truncated portable PDB stream header".into());
    }
    let count = read_u16(buf, streams_at + 2, true)? as usize;
    let mut pos = streams_at + 4;
    let mut streams = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        if pos + 8 > buf.len() {
            return Err("truncated portable PDB stream header".into());
        }
        let offset = read_u32(buf, pos, true)? as usize;
        let size = read_u32(buf, pos + 4, true)? as usize;
        let name_start = pos + 8;
        let Some(name_len) = buf[name_start..].iter().position(|&b| b == 0) else {
            return Err("unterminated portable PDB stream name".into());
        };
        let name = String::from_utf8_lossy(&buf[name_start..name_start + name_len]).into_owned();
        // Names are padded with NULs to a 4-byte boundary.
        pos = name_start + ((name_len + 1 + 3) & !3);
        streams.push(PortableStream { name, offset, size });
    }
    if !streams.iter().any(|stream| stream.name == "#Pdb") {
        // Plain CLI metadata also starts with BSJB but has no `#Pdb` stream.
        return Ok(None);
    }
    let tables = find_stream(buf, &streams, "#~")
        .or_else(|| find_stream(buf, &streams, "#-"))
        .ok_or_else(|| "portable PDB has no table stream".to_string())?;
    let blob = find_stream(buf, &streams, "#Blob")
        .ok_or_else(|| "portable PDB has no #Blob stream".to_string())?;
    Ok(Some(parse_portable_tables(tables, blob)?))
}

/// Extract an embedded portable PDB from a PE image's debug directory
/// (IMAGE_DEBUG_TYPE_EMBEDDED_PORTABLE_PDB = 17). The payload starts with
/// `MPDB`, a u32 uncompressed size, then raw DEFLATE-compressed metadata.
pub fn parse_embedded_portable(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    sections: &[Section],
) -> Result<Option<PdbInfo>, String> {
    let Some((debug_rva, debug_size)) = pe_debug_directory(read) else {
        return Ok(None);
    };
    let Some(debug_offset) = rva_to_offset(sections, debug_rva) else {
        return Ok(None);
    };
    if debug_size == 0 || debug_size > 16 * 1024 * 1024 || debug_offset >= len {
        return Ok(None);
    }
    let table = read(debug_offset, debug_size as usize);
    let mut pos = 0usize;
    while pos + 28 <= table.len() {
        let entry = &table[pos..pos + 28];
        let kind = read_u32(entry, 12, true)?;
        if kind == 17 {
            let size = read_u32(entry, 16, true)? as usize;
            let rva = read_u32(entry, 20, true)? as u64;
            let raw_ptr = read_u32(entry, 24, true)? as usize;
            let offset = if raw_ptr != 0 {
                raw_ptr as u64
            } else {
                match rva_to_offset(sections, rva) {
                    Some(offset) => offset,
                    None => {
                        pos += 28;
                        continue;
                    }
                }
            };
            if size < 8 || size > 128 * 1024 * 1024 || offset >= len {
                pos += 28;
                continue;
            }
            let data = read(offset, size);
            if data.len() < 8 || &data[..4] != b"MPDB" {
                pos += 28;
                continue;
            }
            let expected = read_u32(&data, 4, true)? as usize;
            if expected > MAX_PDB_BYTES as usize {
                return Err(format!("embedded portable PDB size {expected} is too large"));
            }
            let mut decoder = flate2::read::DeflateDecoder::new(&data[8..]);
            let mut decompressed = Vec::with_capacity(expected);
            decoder
                .take(MAX_PDB_BYTES + 1)
                .read_to_end(&mut decompressed)
                .map_err(|err| format!("embedded portable PDB decompression failed: {err}"))?;
            if decompressed.len() > MAX_PDB_BYTES as usize {
                return Err("embedded portable PDB exceeds size limit".into());
            }
            if let Some(info) = parse_portable_bytes(&decompressed)? {
                return Ok(Some(info));
            }
            return Ok(None);
        }
        pos += 28;
    }
    Ok(None)
}

/// Locate the PE debug data directory (entry 6).
fn pe_debug_directory(read: &dyn Fn(u64, usize) -> Vec<u8>) -> Option<(u64, u64)> {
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
    if count <= 6 {
        return None;
    }
    let entry = dirs_at.checked_add(6 * 8)?;
    let rva = read_u32(&optional, entry, true).ok()? as u64;
    let size = read_u32(&optional, entry + 4, true).ok()? as u64;
    (rva != 0 && size != 0).then_some((rva, size))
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

fn find_stream<'a>(
    buf: &'a [u8],
    streams: &[PortableStream],
    wanted: &str,
) -> Option<&'a [u8]> {
    let stream = streams.iter().find(|stream| stream.name == wanted)?;
    let end = stream.offset.checked_add(stream.size)?;
    (end <= buf.len()).then(|| &buf[stream.offset..end])
}

fn parse_portable_tables(tables: &[u8], blob: &[u8]) -> Result<PdbInfo, String> {
    if tables.len() < 24 {
        return Err("truncated portable PDB table stream".into());
    }
    let heap_sizes = tables[6];
    let valid = read_u64(tables, 8, true)?;
    let mut rows = [0u32; 64];
    let mut pos = 24usize;
    for (bit, slot) in rows.iter_mut().enumerate() {
        if valid & (1u64 << bit) != 0 {
            if pos + 4 > tables.len() {
                return Err("truncated portable PDB row counts".into());
            }
            *slot = read_u32(tables, pos, true)?;
            pos += 4;
        }
    }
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
    let custom_debug_info_parent_size =
        coded_size(&[6, 4, 1, 2, 8, 0x30, 0x32, 0x33, 0x35, 0x31], 5);
    let row_size = |table: usize| -> Result<usize, String> {
        Ok(match table {
            // Document: Name (Blob) + HashAlgorithm (Guid) + Hash (Blob) + Language (Guid).
            0x30 => blob_size + guid_size + blob_size + guid_size,
            // MethodDebugInformation: Document + SequencePoints (Blob).
            0x31 => index_size(0x30) + blob_size,
            // LocalScope: Method + ImportScope + VariableList + ConstantList + StartOffset + Length.
            0x32 => {
                index_size(6) + index_size(0x35) + index_size(0x33) + index_size(0x34) + 4 + 4
            }
            // LocalVariable: Attributes + Index + Name (Blob).
            0x33 => 2 + 2 + blob_size,
            // LocalConstant: Name (Blob) + Signature (Blob).
            0x34 => blob_size + blob_size,
            // ImportScope: Parent + Imports (Blob).
            0x35 => index_size(0x35) + blob_size,
            // StateMachineMethod: MoveNextMethod + KickoffMethod.
            0x36 => index_size(6) + index_size(6),
            // CustomDebugInformation: Parent (coded) + Kind (Guid) + Value (Blob).
            0x37 => custom_debug_info_parent_size + guid_size + blob_size,
            other => {
                return Err(format!(
                    "unsupported portable PDB metadata table 0x{other:02X}"
                ));
            }
        })
    };
    let mut offsets = [usize::MAX; 64];
    for table in 0..64 {
        if rows[table] == 0 {
            continue;
        }
        let size = row_size(table)?;
        offsets[table] = pos;
        let bytes = size
            .checked_mul(rows[table] as usize)
            .ok_or_else(|| "portable PDB table size overflow".to_string())?;
        pos = pos
            .checked_add(bytes)
            .ok_or_else(|| "portable PDB table offset overflow".to_string())?;
        if pos > tables.len() {
            return Err(format!("truncated portable PDB table 0x{table:02X}"));
        }
    }

    // Documents.
    let mut documents = Vec::with_capacity(rows[0x30] as usize);
    if offsets[0x30] != usize::MAX {
        let mut at = offsets[0x30];
        for _ in 0..rows[0x30] {
            let name_idx = read_index(tables, at, blob_size)?;
            at += blob_size;
            let hash_algorithm = read_index(tables, at, guid_size)?;
            at += guid_size;
            let hash_idx = read_index(tables, at, blob_size)?;
            at += blob_size;
            let language = read_index(tables, at, guid_size)?;
            at += guid_size;
            let path = decode_document_name(blob, name_idx)?;
            let hash = if hash_idx == 0 {
                Vec::new()
            } else {
                blob_at(blob, hash_idx)?.to_vec()
            };
            documents.push(SourceDocument {
                path,
                hash_algorithm,
                hash,
                language,
            });
        }
    }

    // MethodDebugInformation (row order matches MethodDef rows).
    let mut methods = Vec::new();
    if offsets[0x31] != usize::MAX {
        let document_size = index_size(0x30);
        let mut at = offsets[0x31];
        for row in 0..rows[0x31] {
            let document = read_index(tables, at, document_size)?;
            at += document_size;
            let sequence_points = read_index(tables, at, blob_size)?;
            at += blob_size;
            let points = if sequence_points == 0 {
                Vec::new()
            } else {
                decode_sequence_points(blob_at(blob, sequence_points)?, document)?
            };
            if document != 0 || !points.is_empty() {
                methods.push(MethodDebugInfo {
                    method_index: row + 1,
                    document,
                    points,
                });
            }
        }
    }

    Ok(PdbInfo {
        kind: PdbKind::Portable,
        documents,
        methods,
        sections: Vec::new(),
    })
}

fn read_index(data: &[u8], at: usize, size: usize) -> Result<u32, String> {
    if size == 4 {
        read_u32(data, at, true)
    } else {
        Ok(read_u16(data, at, true)? as u32)
    }
}

fn blob_at<'a>(blob: &'a [u8], index: u32) -> Result<&'a [u8], String> {
    let at = index as usize;
    if at >= blob.len() {
        return Err(format!("portable PDB blob index {index} out of range"));
    }
    let mut pos = at;
    let length = read_compressed_uint(blob, &mut pos)? as usize;
    let end = pos
        .checked_add(length)
        .ok_or_else(|| "portable PDB blob length overflow".to_string())?;
    if end > blob.len() {
        return Err("truncated portable PDB blob heap entry".into());
    }
    Ok(&blob[pos..end])
}

fn decode_document_name(blob: &[u8], name_index: u32) -> Result<String, String> {
    let raw = blob_at(blob, name_index)?;
    if raw.is_empty() {
        return Ok(String::new());
    }
    let mut pos = 0usize;
    let separator = read_compressed_uint(raw, &mut pos)?;
    let separator = if separator == 0 {
        '/'
    } else {
        char::from_u32(separator).unwrap_or('/')
    };
    let mut parts = Vec::new();
    while pos < raw.len() {
        let part_index = read_compressed_uint(raw, &mut pos)?;
        let part = blob_at(blob, part_index)?;
        parts.push(String::from_utf8_lossy(part).into_owned());
    }
    Ok(parts.join(&separator.to_string()))
}

fn decode_sequence_points(
    blob: &[u8],
    row_document: u32,
) -> Result<Vec<SequencePoint>, String> {
    if blob.is_empty() {
        return Ok(Vec::new());
    }
    let mut pos = 0usize;
    let mut points = Vec::new();
    let mut document = row_document;
    let mut previous_line: i64 = -1;
    let mut previous_column: i64 = 0;
    let mut current_offset: i64 = 0;
    let mut first = true;
    while pos < blob.len() {
        let offset: i64;
        if first {
            // Header: local signature row id.
            let _local_signature = read_compressed_uint(blob, &mut pos)?;
            if document == 0 {
                document = read_compressed_uint(blob, &mut pos)?;
            }
            offset = read_compressed_uint(blob, &mut pos)? as i64;
            first = false;
        } else {
            loop {
                let delta = read_compressed_uint(blob, &mut pos)? as i64;
                if delta == 0 {
                    // Documents are switched by a zero offset delta followed
                    // by the new document row id.
                    document = read_compressed_uint(blob, &mut pos)?;
                    continue;
                }
                current_offset += delta;
                offset = current_offset;
                break;
            }
        }
        current_offset = offset;

        let delta_lines = read_compressed_uint(blob, &mut pos)? as i64;
        let delta_columns = if delta_lines == 0 {
            read_compressed_uint(blob, &mut pos)? as i64
        } else {
            read_compressed_signed(blob, &mut pos)? as i64
        };
        if delta_lines == 0 && delta_columns == 0 {
            points.push(SequencePoint {
                il_offset: offset as u32,
                document,
                start_line: 0,
                start_column: 0,
                end_line: 0,
                end_column: 0,
                hidden: true,
            });
            continue;
        }
        let start_line: i64;
        let start_column: i64;
        if previous_line < 0 {
            start_line = read_compressed_uint(blob, &mut pos)? as i64;
            start_column = read_compressed_uint(blob, &mut pos)? as i64;
        } else {
            let delta_line = read_compressed_signed(blob, &mut pos)? as i64;
            let delta_column = read_compressed_signed(blob, &mut pos)? as i64;
            start_line = previous_line + delta_line;
            start_column = previous_column + delta_column;
        }
        previous_line = start_line;
        previous_column = start_column;
        points.push(SequencePoint {
            il_offset: offset as u32,
            document,
            start_line: start_line.max(0) as u32,
            start_column: start_column.max(0) as u32,
            end_line: (start_line + delta_lines).max(0) as u32,
            end_column: (start_column + delta_columns).max(0) as u32,
            hidden: false,
        });
    }
    Ok(points)
}

fn read_compressed_uint(data: &[u8], pos: &mut usize) -> Result<u32, String> {
    let at = *pos;
    let first = *data
        .get(at)
        .ok_or_else(|| "truncated compressed integer".to_string())?;
    if first & 0x80 == 0 {
        *pos = at + 1;
        Ok(first as u32)
    } else if first & 0xC0 == 0x80 {
        let second = *data
            .get(at + 1)
            .ok_or_else(|| "truncated compressed integer".to_string())?;
        *pos = at + 2;
        Ok((((first & 0x3F) as u32) << 8) | second as u32)
    } else if first & 0xE0 == 0xC0 {
        let bytes = data
            .get(at..at + 4)
            .ok_or_else(|| "truncated compressed integer".to_string())?;
        *pos = at + 4;
        Ok((((first & 0x1F) as u32) << 24)
            | ((bytes[1] as u32) << 16)
            | ((bytes[2] as u32) << 8)
            | bytes[3] as u32)
    } else {
        Err(format!("invalid compressed integer at 0x{at:X}"))
    }
}

fn read_compressed_signed(data: &[u8], pos: &mut usize) -> Result<i32, String> {
    let (value, bytes) = {
        let at = *pos;
        let first = *data
            .get(at)
            .ok_or_else(|| "truncated compressed integer".to_string())?;
        if first & 0x80 == 0 {
            *pos = at + 1;
            (first as u32, 1usize)
        } else if first & 0xC0 == 0x80 {
            let second = *data
                .get(at + 1)
                .ok_or_else(|| "truncated compressed integer".to_string())?;
            *pos = at + 2;
            ((((first & 0x3F) as u32) << 8) | second as u32, 2usize)
        } else if first & 0xE0 == 0xC0 {
            let bytes = data
                .get(at..at + 4)
                .ok_or_else(|| "truncated compressed integer".to_string())?;
            *pos = at + 4;
            (
                (((first & 0x1F) as u32) << 24)
                    | ((bytes[1] as u32) << 16)
                    | ((bytes[2] as u32) << 8)
                    | bytes[3] as u32,
                4usize,
            )
        } else {
            return Err(format!("invalid compressed integer at 0x{at:X}"));
        }
    };
    let negative = value & 1 != 0;
    let mut result = value >> 1;
    if negative {
        result |= match bytes {
            1 => 0xFFFF_FFC0,
            2 => 0xFFFF_E000,
            _ => 0xF000_0000,
        };
    }
    Ok(result as i32)
}

// ---------------------------------------------------------------------------
// Native Windows PDB (MSF 7.00)
// ---------------------------------------------------------------------------

fn parse_native(
    _len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    let sb = read(0, 56);
    if sb.len() < 56 || !looks_like_native(&sb) {
        return Ok(None);
    }
    let block_size = read_u32(&sb, 32, true)? as usize;
    if block_size < 512
        || block_size > 1 << 20
        || !block_size.is_power_of_two()
    {
        return Err(format!("unsupported MSF block size {block_size}"));
    }
    let num_blocks = read_u32(&sb, 40, true)? as usize;
    let dir_bytes = read_u32(&sb, 44, true)? as usize;
    let block_map_addr = read_u32(&sb, 52, true)? as usize;
    if num_blocks == 0 {
        return Err("MSF has no blocks".into());
    }
    if dir_bytes == 0 || dir_bytes > MAX_PDB_BYTES as usize {
        return Err(format!("unsupported MSF directory size {dir_bytes}"));
    }
    let dir_blocks_count = (dir_bytes + block_size - 1) / block_size;
    let map_offset = (block_map_addr as u64)
        .checked_mul(block_size as u64)
        .ok_or_else(|| "MSF block map offset overflow".to_string())?;
    let bm = read(
        map_offset,
        dir_blocks_count
            .checked_mul(4)
            .ok_or_else(|| "MSF block map size overflow".to_string())?,
    );
    if bm.len() < dir_blocks_count * 4 {
        return Err("truncated MSF block map".into());
    }
    let mut dir = Vec::with_capacity(dir_blocks_count * block_size);
    for index in 0..dir_blocks_count {
        let block = read_u32(&bm, index * 4, true)? as usize;
        if block >= num_blocks {
            return Err(format!("MSF directory block {block} out of range"));
        }
        let data = read((block as u64) * block_size as u64, block_size);
        if data.len() < block_size {
            return Err(format!("truncated MSF block {block}"));
        }
        dir.extend_from_slice(&data);
    }
    dir.truncate(dir_bytes);

    if dir.len() < 4 {
        return Err("truncated MSF directory".into());
    }
    let stream_count = read_u32(&dir, 0, true)? as usize;
    if stream_count > MAX_STREAMS {
        return Err(format!("MSF stream count {stream_count} is too large"));
    }
    let sizes_bytes = stream_count
        .checked_mul(4)
        .ok_or_else(|| "MSF stream count overflow".to_string())?;
    if 4 + sizes_bytes > dir.len() {
        return Err("truncated MSF stream sizes".into());
    }
    let mut sizes = Vec::with_capacity(stream_count);
    for index in 0..stream_count {
        sizes.push(read_u32(&dir, 4 + index * 4, true)?);
    }
    let mut stream_blocks: Vec<Vec<u32>> = Vec::with_capacity(stream_count);
    let mut pos = 4 + sizes_bytes;
    for &size in &sizes {
        if size == 0xFFFF_FFFF || size == 0 {
            stream_blocks.push(Vec::new());
            continue;
        }
        if size as u64 > MAX_PDB_BYTES {
            return Err(format!("MSF stream size {size} is too large"));
        }
        let block_count = (size as usize + block_size - 1) / block_size;
        let list_bytes = block_count
            .checked_mul(4)
            .ok_or_else(|| "MSF stream block list overflow".to_string())?;
        if pos + list_bytes > dir.len() {
            return Err("truncated MSF stream block list".into());
        }
        let mut blocks = Vec::with_capacity(block_count);
        for index in 0..block_count {
            let block = read_u32(&dir, pos + index * 4, true)?;
            if block as usize >= num_blocks {
                return Err(format!("MSF stream block {block} out of range"));
            }
            blocks.push(block);
        }
        pos += list_bytes;
        stream_blocks.push(blocks);
    }
    let get_stream = |index: usize| -> Result<Vec<u8>, String> {
        if index >= sizes.len() {
            return Err(format!("MSF stream {index} out of range"));
        }
        let size = sizes[index];
        if size == 0xFFFF_FFFF || size == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(size as usize);
        for &block in &stream_blocks[index] {
            let data = read((block as u64) * block_size as u64, block_size);
            if data.len() < block_size {
                return Err(format!("truncated MSF block {block}"));
            }
            out.extend_from_slice(&data);
        }
        out.truncate(size as usize);
        Ok(out)
    };

    if stream_count <= 3 {
        return Err("native PDB has no DBI stream".into());
    }
    let dbi = get_stream(3)?;
    if dbi.len() < 64 {
        return Err("truncated DBI stream header".into());
    }
    if read_u32(&dbi, 0, true)? != 0xFFFF_FFFF {
        return Err("invalid DBI stream signature".into());
    }
    let dbi_version = read_u32(&dbi, 4, true)?;
    if dbi_version < 19_990_903 {
        return Err(format!("unsupported DBI stream version {dbi_version}"));
    }
    let symbol_record_stream = read_u16(&dbi, 20, true)? as usize;
    let modi_size = read_u32(&dbi, 24, true)? as usize;
    let sec_contrib_size = read_u32(&dbi, 28, true)? as usize;
    let sec_map_size = read_u32(&dbi, 32, true)? as usize;
    let file_info_size = read_u32(&dbi, 36, true)? as usize;
    let type_server_size = read_u32(&dbi, 40, true)? as usize;
    let optional_dbg_size = read_u32(&dbi, 48, true)? as usize;
    let ec_size = read_u32(&dbi, 52, true)? as usize;
    let optional_dbg_at = 64usize
        .checked_add(modi_size)
        .and_then(|v| v.checked_add(sec_contrib_size))
        .and_then(|v| v.checked_add(sec_map_size))
        .and_then(|v| v.checked_add(file_info_size))
        .and_then(|v| v.checked_add(type_server_size))
        .and_then(|v| v.checked_add(ec_size))
        .ok_or_else(|| "DBI substream offset overflow".to_string())?;
    if optional_dbg_at
        .checked_add(optional_dbg_size)
        .is_none_or(|end| end > dbi.len())
    {
        return Err("truncated DBI optional debug header".into());
    }
    // DbgHeaderType::SectionHdr is index 5 in the array of u16 stream indices.
    let section_stream = if optional_dbg_size / 2 > 5 {
        let index = read_u16(&dbi, optional_dbg_at + 5 * 2, true)? as usize;
        (index != 0xFFFF && index < stream_count).then_some(index)
    } else {
        None
    };
    let mut pdb_sections = Vec::new();
    if let Some(index) = section_stream {
        let data = get_stream(index)?;
        for chunk in data.chunks_exact(40) {
            let name_len = chunk[..8].iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&chunk[..name_len]).into_owned();
            let virtual_size = read_u32(chunk, 8, true)? as u64;
            let virtual_address = read_u32(chunk, 12, true)? as u64;
            let raw_size = read_u32(chunk, 16, true)? as u64;
            let characteristics = read_u32(chunk, 36, true)?;
            let executable = characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE) != 0;
            let size = if virtual_size > 0 {
                virtual_size
            } else {
                raw_size
            };
            pdb_sections.push(Section {
                name,
                // Native PDBs carry no image bytes; raw pointers refer to the
                // original PE file, not this PDB.
                offset: 0,
                size,
                address: virtual_address,
                executable,
            });
        }
    }

    let mut symbols = Vec::new();
    if symbol_record_stream != 0xFFFF && symbol_record_stream < stream_count {
        let records = get_stream(symbol_record_stream)?;
        parse_codeview_symbols(&records, &pdb_sections, &mut symbols)?;
    }
    sort_dedupe_symbols(&mut symbols);
    let pdb = PdbInfo {
        kind: PdbKind::Native,
        documents: Vec::new(),
        methods: Vec::new(),
        sections: pdb_sections,
    };
    Ok(Some(BinaryInfo {
        format: BinaryFormat::NativePdb,
        sections: Vec::new(),
        image_base: 0,
        entry: None,
        little_endian: true,
        symbols,
        imports: Vec::new(),
        clr: None,
        java: None,
        dex: None,
        apk: None,
        pdb: Some(pdb),
        wasm: None,
        dwarf: None,
            go_pclntab: None,
    }))
}

fn parse_codeview_symbols(
    records: &[u8],
    sections: &[Section],
    out: &mut Vec<Symbol>,
) -> Result<(), String> {
    let mut pos = 0usize;
    while pos + 4 <= records.len() {
        let length = read_u16(records, pos, true)? as usize;
        let kind = read_u16(records, pos + 2, true)?;
        if length < 2 {
            break;
        }
        let total = length + 2;
        let Some(end) = pos.checked_add(total).filter(|&end| end <= records.len()) else {
            break;
        };
        // Record prefix is length+kind (4 bytes); `length` includes kind and payload.
        let payload = &records[pos + 4..end];
        match kind {
            // S_PUB32: flags, section-relative offset, 1-based section.
            0x110e => {
                if payload.len() > 10 {
                    let flags = read_u32(payload, 0, true)?;
                    let offset = read_u32(payload, 4, true)? as u64;
                    let segment = read_u16(payload, 8, true)? as usize;
                    let name = c_string(payload, 10);
                    if let Some(address) = segment_address(sections, segment, offset) {
                        let symbol_kind = if flags & 0x3 != 0 {
                            SymbolKind::Function
                        } else {
                            SymbolKind::Object
                        };
                        out.push(Symbol {
                            name,
                            address,
                            size: 0,
                            kind: symbol_kind,
                        });
                    }
                }
            }
            // S_GPROC32 / S_LPROC32: Parent..FunctionType (7 u32), CodeOffset
            // u32, Segment u16, Flags u8, then NUL-terminated name.
            0x1110 | 0x110f => {
                if payload.len() > 35 {
                    let code_size = read_u32(payload, 12, true)? as u64;
                    let code_offset = read_u32(payload, 28, true)? as u64;
                    let segment = read_u16(payload, 32, true)? as usize;
                    let name = c_string(payload, 35);
                    if let Some(address) = segment_address(sections, segment, code_offset) {
                        out.push(Symbol {
                            name,
                            address,
                            size: code_size,
                            kind: SymbolKind::Function,
                        });
                    }
                }
            }
            // S_LDATA32 / S_GDATA32 / S_LTHREAD32 / S_GTHREAD32:
            // TypeIndex u32, DataOffset u32, Segment u16, name.
            0x110c | 0x110d | 0x1112 | 0x1113 => {
                if payload.len() > 10 {
                    let offset = read_u32(payload, 4, true)? as u64;
                    let segment = read_u16(payload, 8, true)? as usize;
                    let name = c_string(payload, 10);
                    if let Some(address) = segment_address(sections, segment, offset) {
                        out.push(Symbol {
                            name,
                            address,
                            size: 0,
                            kind: SymbolKind::Object,
                        });
                    }
                }
            }
            _ => {}
        }
        pos = end;
    }
    Ok(())
}

fn segment_address(sections: &[Section], segment: usize, offset: u64) -> Option<u64> {
    if segment == 0 {
        return None;
    }
    let section = sections.get(segment - 1)?;
    Some(section.address.saturating_add(offset))
}

pub(crate) fn sort_dedupe_symbols(symbols: &mut Vec<Symbol>) {
    symbols.sort_by(|a, b| {
        a.address
            .cmp(&b.address)
            .then_with(|| {
                let priority = |kind| match kind {
                    SymbolKind::Function => 0,
                    SymbolKind::Object => 1,
                    SymbolKind::Other => 2,
                };
                priority(a.kind).cmp(&priority(b.kind))
            })
            .then_with(|| a.name.cmp(&b.name))
    });
    symbols.dedup_by(|a, b| a.address == b.address && a.name == b.name);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_u16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u64(out: &mut Vec<u8>, value: u64) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_compressed(out: &mut Vec<u8>, value: u32) {
        if value < 0x80 {
            out.push(value as u8);
        } else if value < 0x4000 {
            out.push(0x80 | ((value >> 8) as u8));
            out.push((value & 0xFF) as u8);
        } else {
            out.push(0xC0 | ((value >> 24) as u8));
            out.push(((value >> 16) & 0xFF) as u8);
            out.push(((value >> 8) & 0xFF) as u8);
            out.push((value & 0xFF) as u8);
        }
    }

    fn add_blob(heap: &mut Vec<u8>, data: &[u8]) -> u32 {
        let offset = heap.len() as u32;
        push_compressed(heap, data.len() as u32);
        heap.extend_from_slice(data);
        offset
    }

    fn portable_pdb_fixture() -> Vec<u8> {
        // Blob heap: empty blob at index 0, path parts, document name, and
        // one sequence-point blob for method 1.
        let mut blob = vec![0u8];
        let src = add_blob(&mut blob, b"src");
        let file = add_blob(&mut blob, b"Program.cs");
        let mut name_data = vec![b'/'];
        push_compressed(&mut name_data, src);
        push_compressed(&mut name_data, file);
        let doc_name = add_blob(&mut blob, &name_data);

        let mut seq = Vec::new();
        seq.push(0); // local signature row id
        seq.push(0); // first IL offset
        seq.push(0); // delta lines
        seq.push(9); // delta columns -> 1 + 9 = 10
        seq.push(10); // start line
        seq.push(1); // start column
        seq.push(4); // next IL offset delta -> 4
        seq.push(1); // delta lines -> 11..12
        seq.push(6); // signed delta columns (+3) -> 9..12
        seq.push(2); // signed delta line (+1) -> line 11
        seq.push(16); // signed delta column (+8) -> column 9
        seq.push(2); // next IL offset delta -> 6
        seq.push(0); // hidden: delta lines 0
        seq.push(0); // hidden: delta columns 0
        let seq_blob = add_blob(&mut blob, &seq);

        let mut tables = Vec::new();
        tables.extend_from_slice(&[0, 0, 0, 0]); // reserved
        tables.extend_from_slice(&[2, 0, 0, 1]); // major, minor, heap sizes, reserved2
        let valid: u64 = (1u64 << 0x30) | (1u64 << 0x31);
        push_u64(&mut tables, valid);
        push_u64(&mut tables, 0); // sorted
        push_u32(&mut tables, 1); // Document rows
        push_u32(&mut tables, 3); // MethodDebugInformation rows
        // Document row: name blob, hash algorithm guid, hash blob, language guid.
        push_u16(&mut tables, doc_name as u16);
        push_u16(&mut tables, 0);
        push_u16(&mut tables, 0);
        push_u16(&mut tables, 0);
        // MethodDebugInformation rows.
        push_u16(&mut tables, 1);
        push_u16(&mut tables, seq_blob as u16);
        push_u16(&mut tables, 1);
        push_u16(&mut tables, 0);
        push_u16(&mut tables, 0);
        push_u16(&mut tables, 0);

        let streams: Vec<(&str, Vec<u8>)> = vec![
            ("#Pdb", vec![0u8; 32]),
            ("#~", tables),
            ("#Blob", blob),
        ];
        let mut root = Vec::new();
        root.extend_from_slice(b"BSJB");
        push_u16(&mut root, 1); // major
        push_u16(&mut root, 1); // minor
        push_u32(&mut root, 0); // reserved
        root.extend_from_slice(&9u32.to_le_bytes()); // version length
        root.extend_from_slice(b"PDB v1.0\0");
        while root.len() % 4 != 0 {
            root.push(0);
        }
        push_u16(&mut root, 0); // flags
        push_u16(&mut root, streams.len() as u16);
        let header_size = |name: &str| 8 + ((name.len() + 1 + 3) & !3);
        let headers_len: usize = streams.iter().map(|(name, _)| header_size(name)).sum();
        let data_start = root.len() + headers_len;
        let mut offset = data_start as u32;
        for (name, data) in &streams {
            push_u32(&mut root, offset);
            push_u32(&mut root, data.len() as u32);
            root.extend_from_slice(name.as_bytes());
            root.push(0);
            while root.len() % 4 != 0 {
                root.push(0);
            }
            offset += data.len() as u32;
        }
        for (_, data) in &streams {
            root.extend_from_slice(data);
        }
        root
    }

    #[test]
    fn parses_portable_pdb_documents_and_sequence_points() {
        let fixture = portable_pdb_fixture();
        let info = BinaryInfo::parse(&fixture).unwrap().unwrap();
        assert_eq!(info.format, BinaryFormat::PortablePdb);
        let pdb = info.pdb.expect("portable PDB info");
        assert_eq!(pdb.kind, PdbKind::Portable);
        assert_eq!(pdb.documents.len(), 1);
        assert_eq!(pdb.documents[0].path, "src/Program.cs");
        assert_eq!(pdb.document_path(1), Some("src/Program.cs"));
        assert_eq!(pdb.document_path(0), None);
        assert_eq!(pdb.methods.len(), 2);
        let method = pdb.method_info(1).expect("method 1 debug info");
        assert_eq!(method.document, 1);
        assert_eq!(
            method.points,
            vec![
                SequencePoint {
                    il_offset: 0,
                    document: 1,
                    start_line: 10,
                    start_column: 1,
                    end_line: 10,
                    end_column: 10,
                    hidden: false,
                },
                SequencePoint {
                    il_offset: 4,
                    document: 1,
                    start_line: 11,
                    start_column: 9,
                    end_line: 12,
                    end_column: 12,
                    hidden: false,
                },
                SequencePoint {
                    il_offset: 6,
                    document: 1,
                    start_line: 0,
                    start_column: 0,
                    end_line: 0,
                    end_column: 0,
                    hidden: true,
                },
            ]
        );
        let method2 = pdb.method_info(2).expect("method 2 row");
        assert!(method2.points.is_empty());
        assert!(pdb.method_info(3).is_none());
    }

    #[test]
    fn bsjb_without_pdb_stream_is_not_portable_pdb() {
        let mut fixture = portable_pdb_fixture();
        let at = fixture
            .windows(4)
            .position(|window| window == b"#Pdb")
            .expect("#Pdb stream name");
        fixture[at..at + 4].copy_from_slice(b"#Pxx");
        assert!(BinaryInfo::parse(&fixture).unwrap().is_none());
    }

    fn codeview_record(kind: u16, mut payload: Vec<u8>) -> Vec<u8> {
        while payload.len() % 4 != 0 {
            payload.push(0);
        }
        let length = (payload.len() + 2) as u16;
        let mut out = Vec::new();
        push_u16(&mut out, length);
        push_u16(&mut out, kind);
        out.extend_from_slice(&payload);
        out
    }

    fn pub32(flags: u32, offset: u32, segment: u16, name: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        push_u32(&mut payload, flags);
        push_u32(&mut payload, offset);
        push_u16(&mut payload, segment);
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        codeview_record(0x110e, payload)
    }

    fn proc32(kind: u16, code_size: u32, code_offset: u32, segment: u16, name: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        for _ in 0..3 {
            push_u32(&mut payload, 0); // parent, end, next
        }
        push_u32(&mut payload, code_size);
        push_u32(&mut payload, 0); // debug start
        push_u32(&mut payload, 0); // debug end
        push_u32(&mut payload, 0); // function type
        push_u32(&mut payload, code_offset);
        push_u16(&mut payload, segment);
        payload.push(0); // proc flags
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        codeview_record(kind, payload)
    }

    fn data32(kind: u16, offset: u32, segment: u16, name: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        push_u32(&mut payload, 0); // type index
        push_u32(&mut payload, offset);
        push_u16(&mut payload, segment);
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        codeview_record(kind, payload)
    }

    fn section_header(
        name: &str,
        virtual_size: u32,
        virtual_address: u32,
        raw_size: u32,
        characteristics: u32,
    ) -> [u8; 40] {
        let mut header = [0u8; 40];
        let bytes = name.as_bytes();
        header[..bytes.len().min(8)].copy_from_slice(&bytes[..bytes.len().min(8)]);
        header[8..12].copy_from_slice(&virtual_size.to_le_bytes());
        header[12..16].copy_from_slice(&virtual_address.to_le_bytes());
        header[16..20].copy_from_slice(&raw_size.to_le_bytes());
        header[36..40].copy_from_slice(&characteristics.to_le_bytes());
        header
    }

    fn native_pdb_fixture() -> Vec<u8> {
        let mut sections = Vec::new();
        sections.extend_from_slice(&section_header(".text", 0x100, 0x1000, 0x100, 0x6000_0020));
        sections.extend_from_slice(&section_header(".data", 0x40, 0x2000, 0x40, 0xC000_0040));

        let mut symbols = Vec::new();
        symbols.extend_from_slice(&pub32(0x2, 0x10, 1, "pub_fn"));
        symbols.extend_from_slice(&proc32(0x1110, 0x40, 0x20, 1, "proc_fn"));
        symbols.extend_from_slice(&pub32(0, 0x8, 2, "global_data"));
        symbols.extend_from_slice(&data32(0x110d, 0x10, 2, "g_data"));

        let mut dbi = vec![0u8; 64 + 22];
        dbi[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        dbi[4..8].copy_from_slice(&19_990_903u32.to_le_bytes());
        dbi[8..12].copy_from_slice(&1u32.to_le_bytes());
        dbi[12..14].copy_from_slice(&0xFFFFu16.to_le_bytes()); // globals
        dbi[16..18].copy_from_slice(&0xFFFFu16.to_le_bytes()); // publics
        dbi[20..22].copy_from_slice(&4u16.to_le_bytes()); // symbol records stream
        dbi[48..52].copy_from_slice(&22u32.to_le_bytes()); // optional debug header size
        dbi[58..60].copy_from_slice(&0x8664u16.to_le_bytes()); // machine x64
        for index in 0..11 {
            dbi[64 + index * 2..64 + index * 2 + 2]
                .copy_from_slice(&0xFFFFu16.to_le_bytes());
        }
        dbi[64 + 5 * 2..64 + 5 * 2 + 2].copy_from_slice(&5u16.to_le_bytes()); // SectionHdr

        let block_size = 512usize;
        let num_blocks = 7usize;
        let mut file = vec![0u8; block_size * num_blocks];
        file[..32].copy_from_slice(MSF_MAGIC);
        file[32..36].copy_from_slice(&(block_size as u32).to_le_bytes());
        file[36..40].copy_from_slice(&1u32.to_le_bytes()); // free block map
        file[40..44].copy_from_slice(&(num_blocks as u32).to_le_bytes());
        file[44..48].copy_from_slice(&40u32.to_le_bytes()); // directory bytes
        file[52..56].copy_from_slice(&2u32.to_le_bytes()); // block map address
        file[2 * block_size..2 * block_size + 4].copy_from_slice(&3u32.to_le_bytes());

        let mut directory = Vec::new();
        push_u32(&mut directory, 6); // stream count
        for size in [
            0xFFFF_FFFFu32,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
            dbi.len() as u32,
            symbols.len() as u32,
            sections.len() as u32,
        ] {
            push_u32(&mut directory, size);
        }
        push_u32(&mut directory, 4); // DBI stream block
        push_u32(&mut directory, 5); // symbol record stream block
        push_u32(&mut directory, 6); // section header stream block
        assert_eq!(directory.len(), 40);
        file[3 * block_size..3 * block_size + directory.len()].copy_from_slice(&directory);
        file[4 * block_size..4 * block_size + dbi.len()].copy_from_slice(&dbi);
        file[5 * block_size..5 * block_size + symbols.len()].copy_from_slice(&symbols);
        file[6 * block_size..6 * block_size + sections.len()].copy_from_slice(&sections);
        file
    }

    #[test]
    fn parses_native_pdb_sections_and_symbols() {
        let fixture = native_pdb_fixture();
        let info = BinaryInfo::parse(&fixture).unwrap().unwrap();
        assert_eq!(info.format, BinaryFormat::NativePdb);
        assert!(info.sections.is_empty());
        let summary: Vec<_> = info
            .symbols
            .iter()
            .map(|symbol| {
                (
                    symbol.address,
                    symbol.name.as_str(),
                    symbol.kind,
                    symbol.size,
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (0x1010, "pub_fn", SymbolKind::Function, 0),
                (0x1020, "proc_fn", SymbolKind::Function, 0x40),
                (0x2008, "global_data", SymbolKind::Object, 0),
                (0x2010, "g_data", SymbolKind::Object, 0),
            ]
        );
        let pdb = info.pdb.expect("native PDB info");
        assert_eq!(pdb.kind, PdbKind::Native);
        assert!(pdb.documents.is_empty());
        assert!(pdb.methods.is_empty());
        assert_eq!(pdb.sections.len(), 2);
        assert_eq!(pdb.sections[0].name, ".text");
        assert_eq!(pdb.sections[0].address, 0x1000);
        assert_eq!(pdb.sections[0].size, 0x100);
        assert!(pdb.sections[0].executable);
        assert_eq!(pdb.sections[1].name, ".data");
        assert_eq!(pdb.sections[1].address, 0x2000);
        assert!(!pdb.sections[1].executable);
    }

    fn embedded_pe_fixture() -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        let portable = portable_pdb_fixture();
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&portable).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut payload = Vec::new();
        payload.extend_from_slice(b"MPDB");
        payload.extend_from_slice(&(portable.len() as u32).to_le_bytes());
        payload.extend_from_slice(&compressed);

        let data_rva = 0x1000u32;
        let data_off = 0x200usize;
        let mut section_data = vec![0u8; 28];
        section_data.extend_from_slice(&payload);
        section_data[12..16].copy_from_slice(&17u32.to_le_bytes());
        section_data[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        section_data[20..24].copy_from_slice(&(data_rva + 28).to_le_bytes());
        section_data[24..28].copy_from_slice(&((data_off + 28) as u32).to_le_bytes());

        let mut bytes = vec![0u8; data_off + section_data.len()];
        bytes[..2].copy_from_slice(b"MZ");
        let e_lfanew = 0x80u32;
        bytes[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        bytes[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&0xE0u16.to_le_bytes());
        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
        bytes[optional + 92..optional + 96].copy_from_slice(&16u32.to_le_bytes());
        let debug_entry = optional + 96 + 6 * 8;
        bytes[debug_entry..debug_entry + 4].copy_from_slice(&data_rva.to_le_bytes());
        bytes[debug_entry + 4..debug_entry + 8].copy_from_slice(&28u32.to_le_bytes());
        let table = optional + 0xE0;
        bytes[table..table + 6].copy_from_slice(b".rdata");
        bytes[table + 8..table + 12].copy_from_slice(&(section_data.len() as u32).to_le_bytes());
        bytes[table + 12..table + 16].copy_from_slice(&data_rva.to_le_bytes());
        bytes[table + 16..table + 20].copy_from_slice(&(section_data.len() as u32).to_le_bytes());
        bytes[table + 20..table + 24].copy_from_slice(&(data_off as u32).to_le_bytes());
        bytes[table + 36..table + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        bytes[data_off..data_off + section_data.len()].copy_from_slice(&section_data);
        bytes
    }

    #[test]
    fn parses_embedded_portable_pdb_in_pe() {
        let fixture = embedded_pe_fixture();
        let info = BinaryInfo::parse(&fixture).unwrap().unwrap();
        assert_eq!(info.format, BinaryFormat::Pe32);
        assert!(info.clr.is_none());
        let pdb = info.pdb.expect("embedded portable PDB");
        assert_eq!(pdb.kind, PdbKind::Portable);
        assert_eq!(pdb.documents.len(), 1);
        assert_eq!(pdb.documents[0].path, "src/Program.cs");
        let method = pdb.method_info(1).expect("method 1 debug info");
        assert_eq!(method.points.len(), 3);
        assert_eq!(method.points[1].il_offset, 4);
        assert_eq!(method.points[1].start_line, 11);
    }
}
