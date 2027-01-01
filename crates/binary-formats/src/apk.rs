//! Android APK (ZIP) archive parser with embedded DEX discovery.
//!
//! Parses the ZIP central directory without external crates, lists archive
//! entries and extracts `classes*.dex` members (stored or DEFLATE compressed)
//! into [`DexInfo`](super::dex::DexInfo) metadata.

use std::io::Read;

use flate2::read::DeflateDecoder;

use super::axml::{self, AndroidManifest};
use super::dex::{self, DexInfo};
use super::{BinaryFormat, BinaryInfo, Import, Section, Symbol, SymbolKind, read_u16, read_u32};

const ZIP_LOCAL_MAGIC: u32 = 0x0403_4B50;
const ZIP_CENTRAL_MAGIC: u32 = 0x0201_4B50;
const ZIP_EOCD_MAGIC: u32 = 0x0605_4B50;
const MAX_APK_ENTRIES: usize = 100_000;
const MAX_APK_MEMBERS: usize = 512;
const MAX_DEX_ENTRY_UNCOMPRESSED: u64 = 64 * 1024 * 1024;
const MAX_TOTAL_DEX_BYTES: usize = 128 * 1024 * 1024;
const MAX_MANIFEST_UNCOMPRESSED: usize = 8 * 1024 * 1024;

/// One central-directory entry in an APK archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApkEntry {
    pub name: String,
    pub compression: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
    /// File offset of the entry payload, when it can be read from the archive.
    pub data_offset: Option<u64>,
    pub is_directory: bool,
}

impl ApkEntry {
    pub fn is_dex(&self) -> bool {
        is_dex_name(&self.name)
    }

    pub fn is_manifest(&self) -> bool {
        self.name == "AndroidManifest.xml"
    }
}

/// One embedded DEX payload discovered inside an APK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApkDex {
    /// Archive member name (`classes.dex`, `classes2.dex`, ...).
    pub name: String,
    /// True when the member is stored uncompressed and offsets map into the
    /// outer APK file.
    pub stored: bool,
    /// Outer APK file offset of the DEX payload when stored.
    pub data_offset: Option<u64>,
    /// Parsed DEX tables. When `data_offset` is present, method code offsets
    /// are already translated to outer-file offsets.
    pub dex: DexInfo,
}

/// Parsed Android APK metadata attached to a [`BinaryInfo`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApkInfo {
    pub entries: Vec<ApkEntry>,
    pub dexes: Vec<ApkDex>,
    /// Parsed binary `AndroidManifest.xml`, when present and well-formed.
    pub manifest: Option<AndroidManifest>,
}

impl ApkInfo {
    pub fn entry(&self, name: &str) -> Option<&ApkEntry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    pub fn total_methods(&self) -> usize {
        self.dexes.iter().map(|dex| dex.dex.methods.len()).sum()
    }
}

pub fn looks_like_zip(head: &[u8]) -> bool {
    head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06")
}

fn is_dex_name(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    base == "classes.dex"
        || base
            .strip_prefix("classes")
            .and_then(|rest| rest.strip_suffix(".dex"))
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// Parse an APK archive. Returns `Ok(None)` for non-Android ZIP files so they
/// can fall back to raw inspection.
pub fn parse_file(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
) -> Result<Option<BinaryInfo>, String> {
    let head = read(0, len.min(64) as usize);
    if !looks_like_zip(&head) {
        return Ok(None);
    }
    let tail_len = len.min(65_557) as usize;
    let tail_start = len - tail_len as u64;
    let tail = read(tail_start, tail_len);
    let Some(eocd_rel) = find_eocd(&tail) else {
        return Err("APK/ZIP: missing end-of-central-directory record".into());
    };
    if tail.len() < eocd_rel + 22 {
        return Err("APK/ZIP: truncated end-of-central-directory record".into());
    }
    let eocd = &tail[eocd_rel..eocd_rel + 22];
    let disk = read_u16(eocd, 4, true)?;
    let cd_disk = read_u16(eocd, 6, true)?;
    let entries_disk = read_u16(eocd, 8, true)?;
    let entries_total = read_u16(eocd, 10, true)?;
    let cd_size = read_u32(eocd, 12, true)? as u64;
    let cd_offset = read_u32(eocd, 16, true)? as u64;
    if disk != 0 || cd_disk != 0 || entries_disk != entries_total {
        return Err("APK/ZIP: multi-disk archives are not supported".into());
    }
    if entries_total == 0xFFFF || cd_size == u32::MAX as u64 || cd_offset == u32::MAX as u64 {
        return Err("APK/ZIP: ZIP64 archives are not supported".into());
    }
    if entries_total as usize > MAX_APK_ENTRIES {
        return Err(format!("APK/ZIP: too many entries ({entries_total})"));
    }
    if cd_size > 64 * 1024 * 1024 || cd_offset.saturating_add(cd_size) > len {
        return Err("APK/ZIP: central directory extends past end of file".into());
    }
    let central = read(cd_offset, cd_size as usize);
    if central.len() as u64 != cd_size {
        return Err("APK/ZIP: truncated central directory".into());
    }

    let mut entries = Vec::with_capacity(entries_total as usize);
    let mut pos = 0usize;
    for _ in 0..entries_total {
        if pos + 46 > central.len() || read_u32(&central, pos, true)? != ZIP_CENTRAL_MAGIC {
            return Err("APK/ZIP: invalid central directory entry".into());
        }
        let flags = read_u16(&central, pos + 8, true)?;
        let compression = read_u16(&central, pos + 10, true)?;
        let crc32 = read_u32(&central, pos + 16, true)?;
        let compressed_size = read_u32(&central, pos + 20, true)? as u64;
        let uncompressed_size = read_u32(&central, pos + 24, true)? as u64;
        let name_len = read_u16(&central, pos + 28, true)? as usize;
        let extra_len = read_u16(&central, pos + 30, true)? as usize;
        let comment_len = read_u16(&central, pos + 32, true)? as usize;
        let local_header_offset = read_u32(&central, pos + 42, true)? as u64;
        let name_start = pos + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| "APK/ZIP: entry name overflow".to_string())?;
        let raw_name = central
            .get(name_start..name_end)
            .ok_or_else(|| "APK/ZIP: truncated entry name".to_string())?;
        let name = String::from_utf8_lossy(raw_name).into_owned();
        let data_offset = entry_data_offset(len, read, local_header_offset)?;
        let is_directory = name.ends_with('/');
        let encrypted = flags & 0x01 != 0;
        entries.push(ApkEntry {
            name,
            compression,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
            data_offset: (!encrypted).then_some(data_offset),
            is_directory,
        });
        pos = name_end
            .checked_add(extra_len)
            .and_then(|p| p.checked_add(comment_len))
            .ok_or_else(|| "APK/ZIP: central entry overflow".to_string())?;
        if pos > central.len() {
            return Err("APK/ZIP: central directory entry extends past end".into());
        }
    }

    let is_android =
        entries.iter().any(ApkEntry::is_manifest) || entries.iter().any(ApkEntry::is_dex);
    if !is_android {
        return Ok(None);
    }

    let mut dex_members: Vec<&ApkEntry> = entries.iter().filter(|entry| entry.is_dex()).collect();
    dex_members.sort_by(|a, b| a.name.cmp(&b.name));
    let mut total_dex = 0usize;
    let mut dexes = Vec::new();
    let mut symbols = Vec::new();
    let mut sections = Vec::new();
    for entry in dex_members {
        if entry.uncompressed_size > MAX_DEX_ENTRY_UNCOMPRESSED {
            return Err(format!(
                "APK/ZIP: {} is too large ({} bytes)",
                entry.name, entry.uncompressed_size
            ));
        }
        let max_take = MAX_DEX_ENTRY_UNCOMPRESSED as usize;
        let raw = extract_member(len, read, entry, max_take)?;
        total_dex = total_dex
            .checked_add(raw.len())
            .ok_or_else(|| "APK/ZIP: total DEX size overflow".to_string())?;
        if total_dex > MAX_TOTAL_DEX_BYTES {
            return Err("APK/ZIP: embedded DEX payloads are too large".into());
        }
        let mut parsed =
            dex::parse_dex(&raw).map_err(|err| format!("APK/ZIP: {}: {err}", entry.name))?;
        let outer_base = (entry.compression == 0)
            .then_some(entry.data_offset)
            .flatten();
        if let Some(base) = outer_base {
            for method in &mut parsed.methods {
                if method.has_code() {
                    method.code_offset = base.saturating_add(method.code_offset);
                }
            }
            for method in parsed.methods.iter().filter(|method| method.has_code()) {
                symbols.push(Symbol {
                    name: method.name.clone(),
                    address: method.code_offset,
                    size: method.code.len() as u64,
                    kind: SymbolKind::Function,
                });
                sections.push(Section {
                    name: method.name.clone(),
                    offset: method.code_offset,
                    size: method.code.len() as u64,
                    address: 0,
                    executable: true,
                    nobits: false,
                });
            }
        }
        dexes.push(ApkDex {
            name: entry.name.clone(),
            stored: entry.compression == 0,
            data_offset: outer_base,
            dex: parsed,
        });
    }

    let manifest = entries
        .iter()
        .find(|entry| entry.is_manifest())
        .and_then(|entry| {
            extract_member(len, read, entry, MAX_MANIFEST_UNCOMPRESSED)
                .ok()
                .and_then(|raw| axml::parse(&raw).ok())
        });

    let mut archive_sections: Vec<Section> = entries
        .iter()
        .filter(|entry| !entry.is_directory && entry.compressed_size > 0)
        .take(MAX_APK_MEMBERS)
        .map(|entry| Section {
            name: entry.name.clone(),
            offset: entry.local_header_offset,
            size: entry.compressed_size,
            address: entry.local_header_offset,
            executable: false,
            nobits: false,
        })
        .collect();
    for method_section in sections {
        // Keep code sections visible after member sections; display_sections
        // sorts code first.
        archive_sections.push(method_section);
    }

    Ok(Some(BinaryInfo {
        format: BinaryFormat::Apk,
        sections: archive_sections,
        image_base: 0,
        entry: None,
        little_endian: true,
        symbols,
        imports: Vec::<Import>::new(),
        clr: None,
        java: None,
        dex: None,
        apk: Some(ApkInfo {
            entries,
            dexes,
            manifest,
        }),
        pdb: None,
        wasm: None,
        dwarf: None,
        go_pclntab: None,
    }))
}

fn find_eocd(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    (0..=tail.len() - 22).rev().find(|&pos| {
        u32::from_le_bytes(tail[pos..pos + 4].try_into().unwrap_or([0; 4])) == ZIP_EOCD_MAGIC
    })
}

fn entry_data_offset(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    local_header_offset: u64,
) -> Result<u64, String> {
    let header = read(local_header_offset, 30);
    if header.len() < 30 || read_u32(&header, 0, true)? != ZIP_LOCAL_MAGIC {
        return Err(format!(
            "APK/ZIP: invalid local header at 0x{local_header_offset:X}"
        ));
    }
    let name_len = read_u16(&header, 26, true)? as u64;
    let extra_len = read_u16(&header, 28, true)? as u64;
    let data_offset = local_header_offset
        .checked_add(30)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or_else(|| "APK/ZIP: entry data offset overflow".to_string())?;
    if data_offset > len {
        return Err("APK/ZIP: entry data starts past end of file".into());
    }
    Ok(data_offset)
}

fn extract_member(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    entry: &ApkEntry,
    max_uncompressed: usize,
) -> Result<Vec<u8>, String> {
    let Some(data_offset) = entry.data_offset else {
        return Err(format!("APK/ZIP: {} is encrypted", entry.name));
    };
    let Some(data_end) = data_offset.checked_add(entry.compressed_size) else {
        return Err(format!("APK/ZIP: {} data range overflow", entry.name));
    };
    if data_end > len {
        return Err(format!("APK/ZIP: {} extends past end of file", entry.name));
    }
    if entry.compressed_size > MAX_DEX_ENTRY_UNCOMPRESSED {
        return Err(format!(
            "APK/ZIP: {} compressed payload is too large",
            entry.name
        ));
    }
    let compressed = read(data_offset, entry.compressed_size as usize);
    if compressed.len() as u64 != entry.compressed_size {
        return Err(format!("APK/ZIP: truncated data for {}", entry.name));
    }
    match entry.compression {
        0 => {
            if compressed.len() > max_uncompressed {
                return Err(format!("APK/ZIP: {} is too large", entry.name));
            }
            Ok(compressed)
        }
        8 => {
            let mut decoder = DeflateDecoder::new(compressed.as_slice());
            let mut out = Vec::new();
            let mut limited = decoder.by_ref().take((max_uncompressed as u64) + 1);
            limited
                .read_to_end(&mut out)
                .map_err(|err| format!("APK/ZIP: inflate {}: {err}", entry.name))?;
            if out.len() > max_uncompressed {
                return Err(format!("APK/ZIP: inflated {} is too large", entry.name));
            }
            Ok(out)
        }
        other => Err(format!(
            "APK/ZIP: unsupported compression method {other} for {}",
            entry.name
        )),
    }
}

/// Extract one APK entry as raw bytes (stored or DEFLATE), bounded by
/// `max_uncompressed` to avoid decompression bombs.
pub fn extract_entry(
    len: u64,
    read: &dyn Fn(u64, usize) -> Vec<u8>,
    entry: &ApkEntry,
    max_uncompressed: usize,
) -> Result<Vec<u8>, String> {
    extract_member(len, read, entry, max_uncompressed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;

    fn push_u16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_le_bytes());
    }
    fn push_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    /// Minimal ZIP writer with optional DEFLATE compression.
    fn make_zip(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data, compress) in files {
            let local_offset = out.len() as u32;
            let payload = if compress {
                let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
                encoder.write_all(data).unwrap();
                encoder.finish().unwrap()
            } else {
                data.to_vec()
            };
            let method = if compress { 8u16 } else { 0u16 };
            // Local file header.
            push_u32(&mut out, ZIP_LOCAL_MAGIC);
            push_u16(&mut out, 20);
            push_u16(&mut out, 0);
            push_u16(&mut out, method);
            push_u16(&mut out, 0);
            push_u16(&mut out, 0);
            push_u32(&mut out, 0);
            push_u32(&mut out, payload.len() as u32);
            push_u32(&mut out, data.len() as u32);
            push_u16(&mut out, name.len() as u16);
            push_u16(&mut out, 0);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&payload);

            // Central directory record.
            push_u32(&mut central, ZIP_CENTRAL_MAGIC);
            push_u16(&mut central, 20);
            push_u16(&mut central, 20);
            push_u16(&mut central, 0);
            push_u16(&mut central, method);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u32(&mut central, 0);
            push_u32(&mut central, payload.len() as u32);
            push_u32(&mut central, data.len() as u32);
            push_u16(&mut central, name.len() as u16);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u32(&mut central, 0);
            push_u32(&mut central, local_offset);
            central.extend_from_slice(name.as_bytes());
        }
        let central_offset = out.len() as u32;
        let central_size = central.len() as u32;
        out.extend_from_slice(&central);
        push_u32(&mut out, ZIP_EOCD_MAGIC);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0);
        push_u16(&mut out, files.len() as u16);
        push_u16(&mut out, files.len() as u16);
        push_u32(&mut out, central_size);
        push_u32(&mut out, central_offset);
        push_u16(&mut out, 0);
        out
    }

    fn read_from(bytes: &[u8]) -> impl Fn(u64, usize) -> Vec<u8> + '_ {
        move |off, len| {
            let start = (off as usize).min(bytes.len());
            let end = (start + len).min(bytes.len());
            bytes[start..end].to_vec()
        }
    }

    #[test]
    fn parses_stored_apk_and_maps_dex_offsets() {
        let dex = crate::dex::tests::sample_dex();
        let apk = make_zip(&[
            ("AndroidManifest.xml", b"\x03\x00manifest", false),
            ("classes.dex", &dex, false),
            ("resources.arsc", b"resources", false),
        ]);
        let info = super::parse_file(apk.len() as u64, &read_from(&apk))
            .expect("parse")
            .expect("apk");
        assert_eq!(info.format, BinaryFormat::Apk);
        let apk_info = info.apk.as_ref().expect("apk info");
        assert_eq!(apk_info.entries.len(), 3);
        assert!(
            apk_info
                .entry("AndroidManifest.xml")
                .is_some_and(ApkEntry::is_manifest)
        );
        assert!(apk_info.entry("classes.dex").is_some_and(ApkEntry::is_dex));
        assert_eq!(apk_info.dexes.len(), 1);
        let dex_member = &apk_info.dexes[0];
        assert!(dex_member.stored);
        assert_eq!(dex_member.dex.methods.len(), 2);
        let base = dex_member.data_offset.expect("stored offset");
        assert!(
            dex_member
                .dex
                .methods
                .iter()
                .all(|method| method.code_offset > base)
        );
        assert_eq!(info.symbols.len(), 2);
        assert!(info.symbols.iter().all(|symbol| symbol.address > base));
    }

    #[test]
    fn parses_manifest_and_extracts_entries() {
        let manifest = crate::axml::tests::sample_manifest();
        let apk = make_zip(&[
            ("AndroidManifest.xml", &manifest, true),
            ("assets/hello.txt", b"hello zip", true),
            ("stored.bin", b"stored payload", false),
        ]);
        let info = super::parse_file(apk.len() as u64, &read_from(&apk))
            .expect("parse")
            .expect("apk");
        let apk_info = info.apk.as_ref().expect("apk info");
        let parsed = apk_info.manifest.as_ref().expect("manifest");
        assert_eq!(parsed.package.as_deref(), Some("com.example.app"));
        assert_eq!(parsed.version_code, Some(42));
        assert_eq!(parsed.min_sdk, Some(21));
        assert_eq!(parsed.target_sdk, Some(35));
        assert_eq!(parsed.permissions, vec!["android.permission.INTERNET"]);
        assert_eq!(parsed.activities, vec!["com.example.app.MainActivity"]);

        let read = read_from(&apk);
        let deflated = apk_info.entry("assets/hello.txt").expect("deflated");
        assert_eq!(
            super::extract_entry(apk.len() as u64, &read, deflated, 1024).unwrap(),
            b"hello zip"
        );
        let stored = apk_info.entry("stored.bin").expect("stored");
        assert_eq!(
            super::extract_entry(apk.len() as u64, &read, stored, 1024).unwrap(),
            b"stored payload"
        );
        assert!(super::extract_entry(apk.len() as u64, &read, deflated, 4).is_err());
    }

    #[test]
    fn parses_deflated_dex_and_rejects_non_android_zip() {
        let dex = crate::dex::tests::sample_dex();
        let apk = make_zip(&[
            ("AndroidManifest.xml", b"manifest", true),
            ("classes.dex", &dex, true),
            ("classes2.dex", &dex, true),
        ]);
        let info = super::parse_file(apk.len() as u64, &read_from(&apk))
            .expect("parse")
            .expect("apk");
        let apk_info = info.apk.expect("apk info");
        assert_eq!(apk_info.dexes.len(), 2);
        assert!(
            apk_info
                .dexes
                .iter()
                .all(|dex| !dex.stored && dex.data_offset.is_none())
        );
        assert_eq!(apk_info.total_methods(), 4);
        assert!(info.symbols.is_empty());

        let zip = make_zip(&[("hello.txt", b"hi", false)]);
        assert!(
            super::parse_file(zip.len() as u64, &read_from(&zip))
                .expect("parse")
                .is_none()
        );
    }

    #[test]
    fn malformed_archives_report_errors() {
        let bytes = b"PK\x03\x04garbage";
        assert!(super::parse_file(bytes.len() as u64, &read_from(bytes)).is_err());
        let apk = make_zip(&[("classes.dex", b"not dex", false)]);
        assert!(super::parse_file(apk.len() as u64, &read_from(&apk)).is_err());
    }
}
