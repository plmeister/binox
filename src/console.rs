//! Console REPL for Binox: a text-mode interface over the same model as
//! the GUI (DocumentBuffer + decode table + disassembler).
//!
//! Commands (each line is one command):
//! - `open <path>` — open a file (repeatable; last one becomes active)
//! - `inspect [offset] [count]` — print the data-format table for bytes at
//!   the cursor (default: offset 0, count 8)
//! - `hex [offset] [count]` — print a hex dump from offset
//! - `disasm <arch> [offset] [count]` — disassemble using inst-decoders
//! - `analyze <arch> [max] [focus]` — decode executable sections and run inst-analysis
//!   (classification, functions, call graph, constants, CFG, xrefs); PDB
//!   files print documents/sequence points or native symbols
//! - `pdb` — show debug info/symbols for an open PDB file
//! - `info` — format, image base, sections, symbol/import/PDB counts
//! - `symbols [filter]` / `imports [filter]` — list demangled symbols/imports
//! - `v2f <address>` / `f2v <offset>` — address (VA/RVA) <-> file offset
//! - `--script <file>` / `--exec "<cmd>; ..."` run commands non-interactively
//! - `quit` / `help`

use std::io::{self, BufRead, Write};

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::binary;
use crate::buffer::DocumentBuffer;
use crate::decode::decode_table;
use crate::disasm::{self, InstructionExt};
use inst_analysis::{
    BlockId, ReferenceKind, ResolvedConstant, analyze_program_with_names, build_cfg,
    build_xrefs,
};

struct Console {
    buffer: Option<DocumentBuffer>,
    path: Option<PathBuf>,
}

impl Console {
    fn new() -> Self {
        Self {
            buffer: None,
            path: None,
        }
    }

    fn open(&mut self, raw: &str) {
        match crate::util::resolve_path(raw) {
            Ok(path) => match DocumentBuffer::open(&path) {
                Ok(buffer) => {
                    self.buffer = Some(buffer);
                    self.path = Some(path.clone());
                    println!("Opened {}", path.display());
                }
                Err(err) => println!("Could not open {raw}: {err}"),
            },
            Err(err) => println!("Bad path: {err}"),
        }
    }

    fn inspect(&mut self, args: &[String]) {
        let (offset, count) = match args {
            [one] => (0, one.parse::<usize>().unwrap_or(8).min(64)),
            [off, cnt] => (
                off.parse::<u64>().unwrap_or(0),
                cnt.parse::<usize>().unwrap_or(8).min(64),
            ),
            _ => (0, 8),
        };
        let Some(buffer) = self.buffer.as_ref() else {
            println!("No file open");
            return;
        };
        let len = buffer.len();
        if offset >= len {
            println!("offset {offset} beyond end ({len})");
            return;
        }
        let count = count.min((len - offset) as usize);
        let bytes = buffer.slice(offset, count);
        if bytes.is_empty() {
            println!("(no bytes)");
            return;
        }
        for row in decode_table(&bytes) {
            println!(
                "{:<10} {:>20} {:<20} {:<21}",
                row.format, row.decimal, row.hex, row.oct
            );
        }
    }

    fn hex(&mut self, args: &[String]) {
        let (offset, count) = match args {
            [one] => (0, one.parse::<usize>().unwrap_or(16)),
            [off, cnt] => (
                off.parse::<u64>().unwrap_or(0),
                cnt.parse::<usize>().unwrap_or(16),
            ),
            _ => (0, 16),
        };
        let Some(buffer) = self.buffer.as_ref() else {
            println!("No file open");
            return;
        };
        if offset >= buffer.len() {
            println!("offset {offset} beyond end");
            return;
        }
        let count = count.min((buffer.len() - offset) as usize);
        for (row_ix, chunk) in buffer.slice(offset, count).chunks(16).enumerate() {
            let addr = offset + (row_ix * 16) as u64;
            let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02X}")).collect();
            let ascii: String = chunk
                .iter()
                .map(|&b| {
                    if (0x20..=0x7E).contains(&b) {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            println!("{addr:08X}  {:<47}  {ascii}", hex.join(" "));
        }
    }

    fn disasm(&mut self, args: &[String]) {
        let arch_raw = args.first().map(|s| s.as_str()).unwrap_or("x86-64");
        let arch = match disasm::Arch::parse(arch_raw) {
            Some(arch) => arch,
            None => {
                println!("Unknown architecture: {arch_raw}");
                println!(
                    "Available: {}",
                    disasm::Arch::ALL
                        .iter()
                        .map(|a| a.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                return;
            }
        };
        let (offset, count) = match args.get(1..) {
            Some([off, cnt]) => (
                off.parse::<u64>().unwrap_or(0),
                cnt.parse::<usize>().unwrap_or(16),
            ),
            _ => (0, 16),
        };
        let Some(buffer) = self.buffer.as_ref() else {
            println!("No file open");
            return;
        };
        if offset >= buffer.len() {
            println!("offset {offset} beyond end");
            return;
        }
        let count = count.min((buffer.len() - offset) as usize);
        match disasm::disassemble(arch, &buffer.slice(offset, count), offset, count) {
            Ok(insns) => {
                for insn in insns {
                    println!("{}: {}", format!("{:08X}", insn.address_u64()), insn.text());
                }
            }
            Err(err) => println!("Disassembly failed: {err}"),
        }
    }

    fn analyze(&mut self, args: &[String]) {
        let arch_raw = args.first().map(|s| s.as_str()).unwrap_or("x86-64");
        let arch = match disasm::Arch::parse(arch_raw) {
            Some(arch) => arch,
            None => {
                println!("Unknown architecture: {arch_raw}");
                return;
            }
        };
        let max_instructions = args
            .get(1)
            .and_then(|raw| raw.parse::<usize>().ok())
            .unwrap_or(100_000);
        let focus = args.get(2).and_then(|raw| {
            if let Some(hex) = raw.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).ok()
            } else {
                raw.parse::<u64>().ok()
            }
        });
        let Some(buffer) = self.buffer.as_ref() else {
            println!("No file open");
            return;
        };
        let len = buffer.len();
        let parsed = binary::parse_file(len, &|off, read_len| buffer.slice(off, read_len));
        let info = match parsed {
            Ok(info) => info,
            Err(err) => {
                println!("Could not parse binary: {err}");
                return;
            }
        };

        // Standalone PDB files: report symbols and/or source debug info.
        if let Some(format) = info.as_ref().map(|info| info.format)
            && matches!(
                format,
                binary::BinaryFormat::PortablePdb | binary::BinaryFormat::NativePdb
            )
        {
            if let Some(info) = info.as_ref() {
                print_pdb_info(info);
            }
            return;
        }

        // .NET assemblies: analyze each method's IL extracted from metadata.
        if arch == disasm::Arch::Clr
            && let Some(clr) = info.as_ref().and_then(|info| info.clr.as_ref())
            && !clr.methods.is_empty()
        {
            let embedded_pdb = info.as_ref().and_then(|info| info.pdb.as_ref());
            let sibling_pdb = if embedded_pdb.is_none() {
                self.path.as_ref().and_then(|path| {
                    let pdb_path = path.with_extension("pdb");
                    let bytes = std::fs::read(&pdb_path).ok()?;
                    match binary::BinaryInfo::parse(&bytes) {
                        Ok(Some(info)) if info.pdb.is_some() => Some((pdb_path, info)),
                        _ => None,
                    }
                })
            } else {
                None
            };
            println!("== CLR assembly: {} methods ==", clr.methods.len());
            if embedded_pdb.is_some() {
                println!("source PDB: embedded");
            } else if let Some((pdb_path, _)) = &sibling_pdb {
                println!("source PDB: {}", pdb_path.display());
            }
            for method in &clr.methods {
                let mut instructions = match disasm::disassemble(
                    disasm::Arch::Clr,
                    &method.il,
                    0,
                    max_instructions,
                ) {
                    Ok(instructions) => instructions,
                    Err(err) => {
                        println!("== {} @ {:#x}: disassembly failed: {err} ==", method.name, method.rva);
                        continue;
                    }
                };
                if instructions.is_empty() {
                    continue;
                }
                resolve_tokens(&mut instructions, &clr.token_names);
                let mut names = BTreeMap::new();
                names.insert(0u64, method.name.clone());
                if let Some(pdb) = embedded_pdb.or_else(|| {
                    sibling_pdb
                        .as_ref()
                        .and_then(|(_, info)| info.pdb.as_ref())
                }) {
                    let rid = method.token & 0x00FF_FFFF;
                    if let Some(debug) = pdb.method_info(rid) {
                        println!("  source:");
                        for point in debug.points.iter().take(16) {
                            println!("    {}", format_sequence_point(pdb, point));
                        }
                        if debug.points.len() > 16 {
                            println!("    … {} more points", debug.points.len() - 16);
                        }
                    }
                }
                print_analysis(
                    &format!("{} [RVA {:#x}]", method.name, method.rva),
                    0,
                    method.il.len(),
                    &instructions,
                    focus,
                    &names,
                );
            }
            return;
        }

        // Java class files: analyze each method's Code attribute bytecode.
        if arch == disasm::Arch::Jvm
            && let Some(java) = info.as_ref().and_then(|info| info.java.as_ref())
            && !java.methods.is_empty()
        {
            println!("== Java class {}: {} methods ==", java.class_name, java.methods.len());
            for method in &java.methods {
                let mut instructions = match disasm::disassemble(
                    disasm::Arch::Jvm,
                    &method.code,
                    0,
                    max_instructions,
                ) {
                    Ok(instructions) => instructions,
                    Err(err) => {
                        println!(
                            "== {} @ {:#x}: disassembly failed: {err} ==",
                            method.name, method.code_offset
                        );
                        continue;
                    }
                };
                if instructions.is_empty() {
                    continue;
                }
                resolve_tokens(&mut instructions, &java.token_names);
                let mut names = BTreeMap::new();
                names.insert(0u64, method.name.clone());
                print_analysis(
                    &format!("{} [file {:#x}]", method.name, method.code_offset),
                    0,
                    method.code.len(),
                    &instructions,
                    focus,
                    &names,
                );
            }
            return;
        }

        let symbols = info
            .as_ref()
            .map(|info| info.symbols.clone())
            .unwrap_or_default();
        let mut symbol_names: BTreeMap<u64, String> = BTreeMap::new();
        for symbol in &symbols {
            symbol_names
                .entry(symbol.address)
                .or_insert_with(|| symbol.display_name().into_owned());
        }
        let imports = info
            .as_ref()
            .map(|info| info.imports.clone())
            .unwrap_or_default();
        let sections = match info {
            Some(info) => {
                let mut executable: Vec<_> = info
                    .sections
                    .into_iter()
                    .filter(|section| section.executable && section.size > 0)
                    .collect();
                executable.sort_by_key(|section| section.offset);
                if executable.is_empty() {
                    vec![binary::raw_section(len)]
                } else {
                    executable
                }
            }
            None => vec![binary::raw_section(len)],
        };
        if !symbol_names.is_empty() {
            println!("symbols: {}", symbol_names.len());
        }
        if !imports.is_empty() {
            println!("imports: {}", imports.len());
        }
        for section in sections {
            let size = section.size.min(8 * 1024 * 1024) as usize;
            let bytes = buffer.slice(section.offset, size);
            let instructions =
                match disasm::disassemble(arch, &bytes, section.address, max_instructions) {
                    Ok(instructions) => instructions,
                    Err(err) => {
                        println!("== {}: disassembly failed: {err} ==", section.name);
                        continue;
                    }
                };
            if instructions.is_empty() {
                continue;
            }
            print_analysis(
                &section.name,
                section.address,
                size,
                &instructions,
                focus,
                &symbol_names,
            );
        }
    }

    fn show_pdb(&mut self) {
        let Some(buffer) = self.buffer.as_ref() else {
            println!("No file open");
            return;
        };
        let len = buffer.len();
        let parsed = binary::parse_file(len, &|off, read_len| buffer.slice(off, read_len));
        match parsed {
            Ok(Some(info)) if info.pdb.is_some() => print_pdb_info(&info),
            Ok(_) => println!("Not a PDB file"),
            Err(err) => println!("Could not parse PDB: {err}"),
        }
    }

    fn parse_info(&self) -> Option<binary::BinaryInfo> {
        let buffer = self.buffer.as_ref()?;
        let len = buffer.len();
        match binary::parse_file(len, &|off, read_len| buffer.slice(off, read_len)) {
            Ok(info) => info,
            Err(err) => {
                println!("Could not parse binary: {err}");
                None
            }
        }
    }

    fn show_info(&mut self) {
        let Some(buffer) = self.buffer.as_ref() else {
            println!("No file open");
            return;
        };
        let size = buffer.len();
        let Some(info) = self.parse_info() else {
            return;
        };
        println!("format: {}", info.format.label());
        println!("size: {size} bytes ({size:#x})");
        if info.image_base != 0 {
            println!("image base: {:#x}", info.image_base);
        }
        println!(
            "sections: {}  symbols: {}  imports: {}",
            info.sections.len(),
            info.symbols.len(),
            info.imports.len()
        );
        if let Some(pdb) = &info.pdb {
            match pdb.kind {
                binary::pdb::PdbKind::Portable => println!(
                    "pdb: portable ({} documents, {} methods)",
                    pdb.documents.len(),
                    pdb.methods.len()
                ),
                binary::pdb::PdbKind::Native => {
                    println!("pdb: native ({} sections)", pdb.sections.len())
                }
            }
        }
        let sections: Vec<&binary::Section> = if info.sections.is_empty() {
            info.pdb
                .as_ref()
                .map(|pdb| pdb.sections.iter().collect())
                .unwrap_or_default()
        } else {
            info.sections.iter().collect()
        };
        for section in sections.iter().take(64) {
            println!(
                "  {:<16} addr {:#x}..{:#x} file {:#x}..{:#x} {}",
                section.name,
                section.address,
                section.address.saturating_add(section.size),
                section.offset,
                section.offset.saturating_add(section.size),
                if section.executable { "code" } else { "data" }
            );
        }
        if sections.len() > 64 {
            println!("  … {} more sections", sections.len() - 64);
        }
    }

    fn show_symbols(&mut self, args: &[String]) {
        let Some(info) = self.parse_info() else {
            if self.buffer.is_some() {
                println!("Unrecognised or unreadable binary format");
            } else {
                println!("No file open");
            }
            return;
        };
        let filter = args.first().map(|raw| raw.to_lowercase());
        let mut shown = 0usize;
        let total = info.symbols.len();
        for symbol in &info.symbols {
            let name = symbol.display_name();
            if let Some(filter) = &filter {
                if !name.to_lowercase().contains(filter)
                    && !symbol.name.to_lowercase().contains(filter)
                {
                    continue;
                }
            }
            if shown >= 200 {
                break;
            }
            println!(
                "  {:#x} {:<8} {:>6}  {}",
                symbol.address,
                format!("{:?}", symbol.kind),
                if symbol.size > 0 {
                    format!("{}", symbol.size)
                } else {
                    "-".to_string()
                },
                name
            );
            shown += 1;
        }
        println!("symbols: {total} (shown {shown})");
    }

    fn show_imports(&mut self, args: &[String]) {
        let Some(info) = self.parse_info() else {
            if self.buffer.is_some() {
                println!("Unrecognised or unreadable binary format");
            } else {
                println!("No file open");
            }
            return;
        };
        let filter = args.first().map(|raw| raw.to_lowercase());
        let mut shown = 0usize;
        for import in &info.imports {
            let name = import.display_name();
            if let Some(filter) = &filter {
                if !name.to_lowercase().contains(filter)
                    && !import.name.to_lowercase().contains(filter)
                {
                    continue;
                }
            }
            if shown >= 200 {
                break;
            }
            let mut details = String::new();
            if let Some(library) = &import.library {
                details.push_str(&format!(" [{library}]"));
            }
            if let Some(slot) = import.slot {
                details.push_str(&format!(" slot={slot:#x}"));
            }
            if let Some(stub) = import.stub {
                details.push_str(&format!(" stub={stub:#x}"));
            }
            println!("  {:<8} {}{}", format!("{:?}", import.kind), name, details);
            shown += 1;
        }
        println!("imports: {} (shown {shown})", info.imports.len());
    }

    fn convert_address(&mut self, args: &[String], to_offset: bool) {
        let Some(raw) = args.first() else {
            println!(
                "Usage: {} <{}>",
                if to_offset { "v2f" } else { "f2v" },
                if to_offset { "address" } else { "file-offset" }
            );
            return;
        };
        let Some(value) = parse_number(raw) else {
            println!("Bad number: {raw} (use decimal or 0x-prefixed hex)");
            return;
        };
        let Some(info) = self.parse_info() else {
            if self.buffer.is_none() {
                println!("No file open");
            }
            return;
        };
        if to_offset {
            match info.address_to_offset(value) {
                Some(offset) => println!("{value:#x} -> file offset {offset:#x} ({offset})"),
                None => println!("Address {value:#x} is not inside a file-backed section"),
            }
        } else {
            match info.offset_to_address(value) {
                Some(address) => {
                    if info.image_base != 0 {
                        let va = info.image_base.saturating_add(address);
                        println!(
                            "file offset {value:#x} -> RVA {address:#x} (VA {va:#x})"
                        );
                    } else {
                        println!("file offset {value:#x} -> address {address:#x}");
                    }
                }
                None => println!("File offset {value:#x} is not inside a mapped section"),
            }
        }
    }

    fn help(&self) {
        println!("Commands:");
        println!("  open <path>      open a file");
        println!(
            "  inspect [off] [n]  print the data-format table for bytes at off (default 0, 8)"
        );
        println!("  hex [off] [n]   print a hex dump from off (default 0, 16)");
        println!(
            "  disasm <arch> [off] [n]  disassemble (archs: x86-16, x86-32, x86-64, arm, thumb, arm64, rv32, rv64, clr, jvm)"
        );
        println!(
            "  analyze <arch> [max]     decode executable sections and print classification, functions, call graph, constants, CFG, xrefs"
        );
        println!("  pdb              show PDB documents/sequence points or native symbols");
        println!("  info             show format, image base, sections, symbols/imports/PDB counts");
        println!("  symbols [filter]  list symbols (demangled), optionally substring-filtered");
        println!("  imports [filter]  list imports with library, slot and PLT stub");
        println!("  v2f <address>    address (VA/RVA) -> file offset");
        println!("  f2v <offset>     file offset -> address (RVA/VA for PE)");
        println!("  quit");
    }
}

fn parse_number(raw: &str) -> Option<u64> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u64>().ok()
    }
}

fn format_sequence_point(
    pdb: &binary::pdb::PdbInfo,
    point: &binary::pdb::SequencePoint,
) -> String {
    if point.hidden {
        return format!("IL_{:04X} hidden", point.il_offset);
    }
    let path = pdb.document_path(point.document).unwrap_or("<unknown>");
    format!(
        "IL_{:04X} {}:{}:{}-{}:{}",
        point.il_offset,
        path,
        point.start_line,
        point.start_column,
        point.end_line,
        point.end_column
    )
}

fn print_pdb_info(info: &binary::BinaryInfo) {
    let Some(pdb) = info.pdb.as_ref() else {
        println!("Not a PDB file");
        return;
    };
    match pdb.kind {
        binary::pdb::PdbKind::Portable => {
            println!(
                "== Portable PDB: {} documents, {} methods with debug info ==",
                pdb.documents.len(),
                pdb.methods.len()
            );
            for (index, document) in pdb.documents.iter().enumerate() {
                println!("  doc {}: {}", index + 1, document.path);
            }
            for method in pdb.methods.iter().take(64) {
                println!(
                    "  method {} (doc {}):",
                    method.method_index, method.document
                );
                for point in method.points.iter().take(32) {
                    println!("    {}", format_sequence_point(pdb, point));
                }
                if method.points.len() > 32 {
                    println!("    … {} more points", method.points.len() - 32);
                }
            }
            if pdb.methods.len() > 64 {
                println!("  … {} more methods", pdb.methods.len() - 64);
            }
        }
        binary::pdb::PdbKind::Native => {
            println!(
                "== Native PDB: {} sections, {} symbols ==",
                pdb.sections.len(),
                info.symbols.len()
            );
            for (index, section) in pdb.sections.iter().enumerate() {
                println!(
                    "  section {}: {} {:#x}..{:#x} {}",
                    index + 1,
                    section.name,
                    section.address,
                    section.address.saturating_add(section.size),
                    if section.executable { "code" } else { "data" }
                );
            }
            for symbol in info.symbols.iter().take(64) {
                println!(
                    "  {:#x} {:?} {} (size {})",
                    symbol.address, symbol.kind, symbol.display_name(), symbol.size
                );
            }
            if info.symbols.len() > 64 {
                println!("  … {} more symbols", info.symbols.len() - 64);
            }
        }
    }
}

fn addr_value(address: inst_model::Address) -> u64 {
    match address {
        inst_model::Address::Virtual(value) | inst_model::Address::FileOffset(value) => value,
        inst_model::Address::MethodOffset(value) => value as u64,
    }
}

fn constant_summary(constant: &ResolvedConstant) -> String {
    let source = match constant.source {
        inst_analysis::ConstantSource::Immediate => "immediate",
        inst_analysis::ConstantSource::BranchTarget => "branch-target",
        inst_analysis::ConstantSource::MemoryPcRelative => "pc-relative",
        inst_analysis::ConstantSource::MemoryAbsolute => "absolute",
        inst_analysis::ConstantSource::Metadata => "metadata",
    };
    format!("{source}={:#x}", constant.value)
}

fn resolve_tokens(
    instructions: &mut [inst_model::Instruction],
    token_names: &BTreeMap<u32, String>,
) {
    for instruction in instructions {
        let mut resolved: Vec<(u32, String)> = Vec::new();
        for entry in &mut instruction.operands {
            if let inst_model::Operand::MetadataRef(meta) = &mut entry.operand
                && meta.name.is_none()
                && let Some(name) = token_names.get(&meta.token)
            {
                meta.name = Some(name.as_str().into());
                resolved.push((meta.token, name.clone()));
            }
        }
        if resolved.is_empty() {
            continue;
        }
        let mut text = instruction.text();
        for (token, name) in resolved {
            text = replace_token_text(&text, &format!("0x{token:08X}"), &name);
            text = replace_token_text(&text, &format!("#{token}"), &name);
        }
        if let Some(new_text) = (!text.is_empty()).then_some(text) {
            inst_decoders::set_syntax(instruction, new_text);
        }
    }
}

/// Replace a metadata token reference in rendered syntax without matching a
/// longer decimal index (`#1` must not rewrite `#13`).
fn replace_token_text(text: &str, needle: &str, replacement: &str) -> String {
    if !text.contains(needle) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(needle) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + needle.len()..];
        if needle.starts_with('#') && after.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            out.push_str(needle);
        } else {
            out.push_str(replacement);
        }
        rest = &rest[pos + needle.len()..];
    }
    out.push_str(rest);
    out
}

fn metadata_name_at(
    instructions: &[inst_model::Instruction],
    address: u64,
    token: u64,
) -> Option<String> {
    instructions
        .iter()
        .find(|instruction| addr_value(instruction.address) == address)?
        .operands
        .iter()
        .find_map(|entry| match &entry.operand {
            inst_model::Operand::MetadataRef(meta)
                if meta.token as u64 == token && meta.name.is_some() =>
            {
                meta.name.as_ref().map(|name| name.to_string())
            }
            _ => None,
        })
}

fn print_analysis(
    name: &str,
    base: u64,
    size: usize,
    instructions: &[inst_model::Instruction],
    focus: Option<u64>,
    symbol_names: &BTreeMap<u64, String>,
) {
    println!(
        "== {name} @ {:#x} ({size} bytes, {} instructions) ==",
        base,
        instructions.len()
    );
    let summary = analyze_program_with_names(instructions, symbol_names);
    let categories: Vec<String> = summary
        .categories
        .iter()
        .map(|(category, count)| format!("{category:?}={count}"))
        .collect();
    println!("categories: {}", categories.join(" "));

    let functions = summary.functions();
    let names: BTreeMap<u64, &str> = functions
        .iter()
        .map(|function| (function.id, function.name.as_str()))
        .collect();
    let focus_function = focus.and_then(|address| {
        functions
            .iter()
            .find(|function| address >= function.start && address <= function.end)
    });
    let focus_range = focus_function.map(|function| (function.start, function.end));
    if let Some(function) = focus_function {
        println!(
            "focus: [{}] {} {:#x}..{:#x} ({} insns)",
            function.id, function.name, function.start, function.end, function.instruction_count
        );
    }
    println!("functions ({}):", functions.len());
    let shown_functions: Vec<_> = match focus_function {
        Some(_) => functions
            .iter()
            .filter(|function| {
                focus_range
                    .is_some_and(|(start, end)| function.start >= start && function.end <= end)
                    || focus
                        .is_some_and(|address| address >= function.start && address <= function.end)
            })
            .collect(),
        None => functions.iter().take(64).collect(),
    };
    for function in &shown_functions {
        let callers = summary.call_graph.callers_of(function.id);
        let callees = summary.call_graph.callees_of(function.id);
        println!(
            "  [{}] {} {:#x}..{:#x} ({} insns) callers={:?} callees={:?}",
            function.id,
            function.name,
            function.start,
            function.end,
            function.instruction_count,
            callers
                .iter()
                .map(|id| names.get(id).copied().unwrap_or("?"))
                .collect::<Vec<_>>(),
            callees
                .iter()
                .map(|id| names.get(id).copied().unwrap_or("?"))
                .collect::<Vec<_>>(),
        );
    }
    if focus_function.is_none() && functions.len() > shown_functions.len() {
        println!(
            "  … {} more functions (pass an address as third arg to focus)",
            functions.len() - shown_functions.len()
        );
    }
    let in_focus =
        |address: u64| focus_range.is_none_or(|(start, end)| address >= start && address <= end);
    let external: Vec<_> = summary
        .call_graph
        .external_calls
        .iter()
        .filter(|edge| in_focus(edge.from))
        .collect();
    if !external.is_empty() {
        println!("external calls ({}):", external.len());
        for edge in external.iter().take(16) {
            match edge.to {
                Some(to) => {
                    let name = if edge.kind == inst_analysis::CallKind::Metadata {
                        metadata_name_at(instructions, edge.from, to).map(|name| format!("{name} "))
                    } else {
                        symbol_names.get(&to).map(|name| format!("{name} "))
                    };
                    println!(
                        "  from {:#x} -> {}{to:#x} ({:?})",
                        edge.from,
                        name.unwrap_or_default(),
                        edge.kind
                    );
                }
                None => println!("  from {:#x} -> indirect ({:?})", edge.from, edge.kind),
            }
        }
    }

    let mut by_source: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (address, constants) in &summary.constants {
        if !in_focus(*address) {
            continue;
        }
        for constant in constants {
            let key = match constant.source {
                inst_analysis::ConstantSource::Immediate => "immediate",
                inst_analysis::ConstantSource::BranchTarget => "branch-target",
                inst_analysis::ConstantSource::MemoryPcRelative => "pc-relative",
                inst_analysis::ConstantSource::MemoryAbsolute => "absolute",
                inst_analysis::ConstantSource::Metadata => "metadata",
            };
            *by_source.entry(key).or_insert(0) += 1;
        }
    }
    println!(
        "constants: {}",
        if by_source.is_empty() {
            "none".to_string()
        } else {
            by_source
                .iter()
                .map(|(source, count)| format!("{source}={count}"))
                .collect::<Vec<_>>()
                .join(" ")
        }
    );
    let mut shown = 0usize;
    for (address, constants) in &summary.constants {
        if !in_focus(*address) {
            continue;
        }
        for constant in constants {
            if shown >= 16 {
                break;
            }
            println!("  {:#x}: {}", address, constant_summary(constant));
            shown += 1;
        }
    }

    let cfg = build_cfg(instructions);
    println!(
        "cfg: {} blocks, {} edges",
        cfg.blocks.len(),
        cfg.edges.len()
    );
    let blocks: Vec<_> = cfg
        .blocks
        .iter()
        .filter(|block| in_focus(addr_value(block.start)))
        .collect();
    for block in blocks.iter().take(40) {
        let description = |ids: &[BlockId]| {
            if ids.is_empty() {
                "-".to_string()
            } else {
                ids.iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            }
        };
        println!(
            "  #{} {:#x}..{:#x} ({} insns) succ=[{}] pred=[{}]{}",
            block.id,
            addr_value(block.start),
            addr_value(block.end),
            block.instructions.len(),
            description(&block.successors),
            description(&block.predecessors),
            if block.has_indirect_successor {
                " indirect"
            } else {
                ""
            },
        );
    }
    if blocks.len() > 40 {
        println!("  … {} more blocks", blocks.len() - 40);
    }

    let xrefs = build_xrefs(instructions);
    let mut kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (_, refs) in xrefs.iter() {
        for reference in refs {
            let key = match reference.kind {
                ReferenceKind::BranchTarget => "branch",
                ReferenceKind::CallTarget => "call",
                ReferenceKind::MemoryAddress => "memory",
                ReferenceKind::Constant => "constant",
                ReferenceKind::String => "string",
                ReferenceKind::Metadata => "metadata",
            };
            *kinds.entry(key).or_insert(0) += 1;
        }
    }
    println!(
        "xrefs: {} targets · {}",
        xrefs.iter().count(),
        kinds
            .iter()
            .map(|(kind, count)| format!("{kind}={count}"))
            .collect::<Vec<_>>()
            .join(" ")
    );
}

impl Console {
    /// Execute one console command. Returns `false` for `quit`/`exit`.
    fn execute_line(&mut self, line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return true;
        }
        let parts: Vec<String> = trimmed.split_whitespace().map(|s| s.to_string()).collect();
        match parts[0].as_str() {
            "open" => {
                if parts.len() < 2 {
                    println!("Usage: open <path>");
                } else {
                    self.open(&parts[1..].join(" "));
                }
            }
            "inspect" => self.inspect(&parts[1..]),
            "hex" => self.hex(&parts[1..]),
            "disasm" => self.disasm(&parts[1..]),
            "analyze" => self.analyze(&parts[1..]),
            "pdb" => self.show_pdb(),
            "info" => self.show_info(),
            "symbols" => self.show_symbols(&parts[1..]),
            "imports" => self.show_imports(&parts[1..]),
            "v2f" => self.convert_address(&parts[1..], true),
            "f2v" => self.convert_address(&parts[1..], false),
            "help" => self.help(),
            "quit" | "exit" => return false,
            other => println!("Unknown command: {other}"),
        }
        true
    }
}

pub fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut console = Console::new();

    if let Some(pos) = args.iter().position(|arg| arg == "--script" || arg == "-f") {
        let Some(path) = args.get(pos + 1) else {
            eprintln!("Usage: binox --script <file>");
            return;
        };
        match std::fs::read_to_string(path) {
            Ok(contents) => {
                for line in contents.lines() {
                    if !console.execute_line(line) {
                        break;
                    }
                }
            }
            Err(err) => eprintln!("Could not read script {path}: {err}"),
        }
        return;
    }
    if let Some(pos) = args.iter().position(|arg| arg == "--exec" || arg == "-c") {
        let Some(script) = args.get(pos + 1) else {
            eprintln!("Usage: binox --exec \"<command>; <command>\"");
            return;
        };
        for line in script.lines().flat_map(|line| line.split(';')) {
            if !console.execute_line(line) {
                break;
            }
        }
        return;
    }

    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();
    loop {
        print!("binox> ");
        io::stdout().flush().ok();
        let Some(line) = lines.next() else {
            break;
        };
        let line = match line {
            Ok(line) => line,
            Err(_) => break,
        };
        if !console.execute_line(&line) {
            break;
        }
    }
}
