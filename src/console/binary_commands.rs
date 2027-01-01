use super::*;

impl Console {
    pub(super) fn open(&mut self, raw: &str) {
        match crate::util::resolve_path(raw) {
            Ok(path) => match DocumentBuffer::open(&path) {
                Ok(buffer) => {
                    let display_path = path.display().to_string();
                    let project_status = crate::annotations::Annotations::load_checked(&path).1;
                    self.buffer = Some(buffer);
                    self.path = Some(path);
                    self.macho_slice = 0;
                    self.trace = None;
                    self.trace_path = None;
                    let detection = match self.parse_info() {
                        Ok(Some(info)) => binary::DetectionStatus::Recognized(info.format),
                        Ok(None) => binary::DetectionStatus::Unsupported,
                        Err(err) => binary::DetectionStatus::Malformed(err),
                    };
                    if self.json_now {
                        emit_json(json!({
                            "command": "open",
                            "ok": true,
                            "path": display_path,
                            "detection": detection.message(),
                            "recognised": detection.is_recognized(),
                            "project": project_status.json(),
                        }));
                    } else {
                        println!("Opened {display_path}");
                        if !detection.is_recognized() {
                            println!("warning: {}", detection.message());
                        }
                        if let Some(warning) = project_status.warning() {
                            println!("warning: {warning}");
                        }
                    }
                }
                Err(err) => self.emit_fail("open", &format!("Could not open {raw}: {err}")),
            },
            Err(err) => self.emit_fail("open", &format!("Bad path: {err}")),
        }
    }

    pub(super) fn inspect(&mut self, args: &[String]) {
        let (offset, count) = match args {
            [one] => (0, parse_number(one).unwrap_or(8).min(64) as usize),
            [off, cnt] => (
                parse_number(off).unwrap_or(0),
                parse_number(cnt).unwrap_or(8).min(64) as usize,
            ),
            _ => (0, 8),
        };
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("inspect", "No file open");
            return;
        };
        let len = buffer.len();
        if offset >= len {
            self.emit_fail("inspect", &format!("offset {offset} beyond end ({len})"));
            return;
        }
        let count = count.min((len - offset) as usize);
        let bytes = buffer.slice(offset, count);
        if bytes.is_empty() {
            if self.json_now {
                emit_json(json!({
                    "command": "inspect",
                    "offset": offset,
                    "count": count,
                    "rows": [],
                }));
            } else {
                println!("(no bytes)");
            }
            return;
        }
        let rows = decode_table(&bytes);
        if self.json_now {
            let rows: Vec<Value> = rows
                .iter()
                .map(|row| {
                    json!({
                        "format": row.format,
                        "decimal": row.decimal,
                        "hex": row.hex,
                        "oct": row.oct,
                    })
                })
                .collect();
            emit_json(json!({
                "command": "inspect",
                "offset": offset,
                "count": count,
                "rows": rows,
            }));
        } else {
            for row in rows {
                println!(
                    "{:<10} {:>20} {:<20} {:<21}",
                    row.format, row.decimal, row.hex, row.oct
                );
            }
        }
    }

    pub(super) fn hex(&mut self, args: &[String]) {
        let (offset, count) = match args {
            [one] => (0, parse_number(one).unwrap_or(16) as usize),
            [off, cnt] => (
                parse_number(off).unwrap_or(0),
                parse_number(cnt).unwrap_or(16) as usize,
            ),
            _ => (0, 16),
        };
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("hex", "No file open");
            return;
        };
        if offset >= buffer.len() {
            self.emit_fail("hex", &format!("offset {offset} beyond end"));
            return;
        }
        let count = count.min((buffer.len() - offset) as usize);
        let data = buffer.slice(offset, count);
        if self.json_now {
            let rows: Vec<Value> = data
                .chunks(16)
                .enumerate()
                .map(|(row_ix, chunk)| {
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
                    json!({
                        "address": addr,
                        "hex": hex.join(" "),
                        "ascii": ascii,
                        "bytes": chunk,
                    })
                })
                .collect();
            emit_json(json!({
                "command": "hex",
                "offset": offset,
                "count": count,
                "rows": rows,
            }));
            return;
        }
        for (row_ix, chunk) in data.chunks(16).enumerate() {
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

    pub(super) fn disasm(&mut self, args: &[String]) {
        let arch_raw = args.first().map(|s| s.as_str()).unwrap_or("x86-64");
        let arch = match disasm::Arch::parse(arch_raw) {
            Some(arch) => arch,
            None => {
                let message = format!(
                    "Unknown architecture: {arch_raw}; available: {}",
                    disasm::Arch::ALL
                        .iter()
                        .map(|a| a.label())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                self.emit_fail("disasm", &message);
                return;
            }
        };
        let (offset, count) = match args.get(1..) {
            Some([off, cnt]) => (
                parse_number(off).unwrap_or(0),
                parse_number(cnt).unwrap_or(16) as usize,
            ),
            _ => (0, 16),
        };
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("disasm", "No file open");
            return;
        };
        if offset >= buffer.len() {
            self.emit_fail("disasm", &format!("offset {offset} beyond end"));
            return;
        }
        let count = count.min((buffer.len() - offset) as usize);
        match disasm::disassemble_with_options(
            arch,
            &buffer.slice(offset, count),
            offset,
            count,
            self.options,
        ) {
            Ok(insns) => {
                let coverage = self.trace.as_ref().map(|trace| trace.coverage(&insns));
                if self.json_now {
                    let instructions: Vec<Value> = insns
                        .iter()
                        .map(|insn| {
                            let mut value = json!({
                                "address": insn.address_u64(),
                                "size": insn.size,
                                "text": insn.text(),
                                "execution_state": execution_state_json(insn.execution_state),
                                "it_state": it_state_json(insn.it_state),
                            });
                            if let Some(coverage) = coverage.as_ref()
                                && let Some(object) = value.as_object_mut()
                            {
                                let count = coverage
                                    .instruction_counts
                                    .get(&insn.address_u64())
                                    .copied()
                                    .unwrap_or(0);
                                object.insert("execution_count".into(), json!(count));
                                object.insert("executed".into(), json!(count > 0));
                            }
                            value
                        })
                        .collect();
                    let mut value = json!({
                        "command": "disasm",
                        "arch": arch.label(),
                        "offset": offset,
                        "count": count,
                        "instructions": instructions,
                    });
                    if let Some(coverage) = coverage.as_ref()
                        && let Some(object) = value.as_object_mut()
                    {
                        object.insert("trace".into(), trace_coverage_json(coverage));
                    }
                    emit_json(value);
                } else {
                    for insn in insns {
                        let trace = coverage
                            .as_ref()
                            .map(|coverage| {
                                let count = coverage
                                    .instruction_counts
                                    .get(&insn.address_u64())
                                    .copied()
                                    .unwrap_or(0);
                                if count > 0 {
                                    format!("  ; executed {count}x")
                                } else {
                                    "  ; not executed".to_string()
                                }
                            })
                            .unwrap_or_default();
                        println!(
                            "{}: {}{trace}",
                            format!("{:08X}", insn.address_u64()),
                            insn.text()
                        );
                    }
                }
            }
            Err(err) => self.emit_fail("disasm", &format!("Disassembly failed: {err}")),
        }
    }

    pub(super) fn show_pdb(&mut self) {
        let json_mode = self.json_now;
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("pdb", "No file open");
            return;
        };
        let len = buffer.len();
        let parsed = binary::parse_file(len, &|off, read_len| buffer.slice(off, read_len));
        match parsed {
            Ok(Some(info)) if info.pdb.is_some() => {
                if json_mode {
                    emit_json(json!({
                        "command": "pdb",
                        "ok": true,
                        "format": info.format.label(),
                        "pdb": info.pdb.as_ref().map(pdb_json),
                    }));
                } else {
                    print_pdb_info(&info);
                }
            }
            Ok(_) => self.emit_fail("pdb", "Not a PDB file"),
            Err(err) => self.emit_fail("pdb", &format!("Could not parse PDB: {err}")),
        }
    }

    pub(super) fn parse_info(&self) -> Result<Option<binary::BinaryInfo>, String> {
        let Some(buffer) = self.buffer.as_ref() else {
            return Err("No file open".to_string());
        };
        let len = buffer.len();
        let read = |off: u64, read_len: usize| buffer.slice(off, read_len);
        let slices = binary::macho::list_fat_slices(len, &read)?;
        let selected = (!slices.is_empty()).then_some(self.macho_slice);
        let mut info = binary::parse_file_with_macho_slice(len, &read, selected)?;
        if let Some(info) = info.as_mut() {
            binary::attach_external_debug(info, self.path.as_deref());
        }
        Ok(info)
    }

    pub(super) fn slice_command(&mut self, args: &[String]) {
        let json_mode = self.json_now;
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("slice", "No file open");
            return;
        };
        let len = buffer.len();
        let slices =
            match binary::macho::list_fat_slices(len, &|off, read_len| buffer.slice(off, read_len))
            {
                Ok(slices) => slices,
                Err(err) => {
                    self.emit_fail("slice", &format!("Could not parse Mach-O slices: {err}"));
                    return;
                }
            };
        if slices.is_empty() {
            self.emit_fail("slice", "Not a Mach-O universal binary");
            return;
        }
        if let Some(raw) = args.first() {
            if raw == "list" {
                if json_mode {
                    let items: Vec<Value> = slices
                        .iter()
                        .map(|slice| {
                            json!({
                                "index": slice.index,
                                "arch": slice.arch,
                                "cputype": slice.cputype,
                                "cpusubtype": slice.cpusubtype,
                                "offset": slice.offset,
                                "size": slice.size,
                                "selected": slice.index == self.macho_slice,
                            })
                        })
                        .collect();
                    emit_json(json!({
                        "command": "slice",
                        "ok": true,
                        "selected": self.macho_slice,
                        "slices": items,
                    }));
                } else {
                    for slice in &slices {
                        println!(
                            "{}slice {}: {} (offset {:#x}, {} bytes)",
                            if slice.index == self.macho_slice {
                                "* "
                            } else {
                                "  "
                            },
                            slice.index,
                            slice.arch,
                            slice.offset,
                            slice.size
                        );
                    }
                }
                return;
            }
            let index = match raw.parse::<usize>() {
                Ok(index) => index,
                Err(_) => {
                    self.emit_fail("slice", "Usage: slice [list|<index>]");
                    return;
                }
            };
            if index >= slices.len() {
                self.emit_fail(
                    "slice",
                    &format!("Slice {index} is out of range ({} available)", slices.len()),
                );
                return;
            }
            self.macho_slice = index;
        }
        let selected = &slices[self.macho_slice];
        if json_mode {
            emit_json(json!({
                "command": "slice",
                "ok": true,
                "selected": selected.index,
                "arch": selected.arch,
                "offset": selected.offset,
                "size": selected.size,
            }));
        } else {
            println!(
                "Mach-O slice {}: {} (offset {:#x}, {} bytes)",
                selected.index, selected.arch, selected.offset, selected.size
            );
        }
    }

    pub(super) fn parsed_info_or_fail(&self, command: &str) -> Option<binary::BinaryInfo> {
        match self.parse_info() {
            Ok(Some(info)) => Some(info),
            Ok(None) => {
                self.emit_fail(
                    command,
                    "Unsupported file format (not a recognised binary container); raw inspection is still available",
                );
                None
            }
            Err(err) => {
                self.emit_fail(command, &format!("Malformed binary: {err}"));
                None
            }
        }
    }

    pub(super) fn show_info(&mut self) {
        let json_mode = self.json_now;
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("info", "No file open");
            return;
        };
        let size = buffer.len();
        let Some(info) = self.parsed_info_or_fail("info") else {
            return;
        };
        let sections: Vec<&binary::Section> = if info.sections.is_empty() {
            info.pdb
                .as_ref()
                .map(|pdb| pdb.sections.iter().collect())
                .unwrap_or_default()
        } else {
            info.sections.iter().collect()
        };
        let slices = self.buffer.as_ref().map(|buffer| {
            let len = buffer.len();
            binary::macho::list_fat_slices(len, &|off, read_len| buffer.slice(off, read_len))
                .unwrap_or_default()
        });
        let slices = slices.unwrap_or_default();
        if json_mode {
            let sections: Vec<Value> = sections
                .iter()
                .map(|section| {
                    json!({
                        "name": section.name,
                        "address": section.address,
                        "offset": section.offset,
                        "size": section.size,
                        "executable": section.executable,
                        "nobits": section.nobits,
                    })
                })
                .collect();
            let slice_json: Vec<Value> = slices
                .iter()
                .map(|slice| {
                    json!({
                        "index": slice.index,
                        "arch": slice.arch,
                        "offset": slice.offset,
                        "size": slice.size,
                        "selected": slice.index == self.macho_slice,
                    })
                })
                .collect();
            emit_json(json!({
                "command": "info",
                "format": info.format.label(),
                "size": size,
                "entry": info.entry,
                "image_base": info.image_base,
                "little_endian": info.little_endian,
                "rebase": self.rebase,
                "effective_base": info.effective_image_base(self.rebase),
                "sections": sections,
                "symbols": info.symbols.len(),
                "imports": info.imports.len(),
                "pdb": info.pdb.as_ref().map(pdb_summary_json),
                "dex": info.dex.as_ref().map(dex_summary_json),
                "apk": info.apk.as_ref().map(apk_summary_json),
                "wasm": info.wasm.as_ref().map(wasm_summary_json),
                "dwarf": info.dwarf.as_ref().map(dwarf_summary_json),
                "go_pclntab": info.go_pclntab.as_ref().map(gopclntab_summary_json),
                "macho_slices": slice_json,
                "selected_macho_slice": self.macho_slice,
            }));
            return;
        }
        println!("format: {}", info.format.label());
        if slices.len() > 1 {
            if let Some(slice) = slices.get(self.macho_slice) {
                println!("slice: {} ({})", slice.index, slice.label());
            }
        }
        println!("size: {size} bytes ({size:#x})");
        if let Some(entry) = info.entry {
            let described = info.describe_address_with_base(entry, self.rebase);
            if let Some(va) = described.va.filter(|va| *va != entry) {
                println!("entry: {entry:#x} (RVA; VA {va:#x})");
            } else {
                println!("entry: {entry:#x}");
            }
        }
        if info.image_base != 0 || self.rebase.is_some() {
            println!("image base: {:#x}", info.image_base);
            if let Some(rebase) = self.rebase {
                println!(
                    "rebased base: {rebase:#x} (effective {:#x})",
                    info.effective_image_base(self.rebase)
                );
            }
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
        if let Some(dex) = &info.dex {
            print_dex_summary(dex);
        }
        if let Some(apk) = &info.apk {
            print_apk_summary(apk);
        }
        if let Some(wasm) = &info.wasm {
            println!(
                "wasm: {} types, {} functions ({} imported), {} exports{}",
                wasm.types.len(),
                wasm.functions.len(),
                wasm.imported_function_count,
                wasm.exports.len(),
                wasm.module_name
                    .as_ref()
                    .map(|name| format!(", module \"{name}\""))
                    .unwrap_or_default()
            );
        }
        if let Some(dwarf) = &info.dwarf {
            print_dwarf_summary(dwarf);
        }
        if let Some(go) = &info.go_pclntab {
            print_gopclntab_summary(go);
        }
        for section in sections.iter().take(64) {
            if section.nobits {
                println!(
                    "  {:<16} addr {:#x}..{:#x} (NOBITS, zero-filled)",
                    section.name,
                    section.address,
                    section.address.saturating_add(section.size),
                );
            } else {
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
        }
        if sections.len() > 64 {
            println!("  … {} more sections", sections.len() - 64);
        }
    }

    pub(super) fn show_dwarf(&mut self, args: &[String]) {
        let json_mode = self.json_now;
        let Some(info) = self.parsed_info_or_fail("dwarf") else {
            return;
        };
        let Some(dwarf) = info.dwarf.as_ref() else {
            self.emit_fail("dwarf", "No DWARF debug info in this file");
            return;
        };
        const VIEWS: [&str; 5] = ["summary", "files", "functions", "inlines", "lines"];
        let (view, filter_raw) = match args.first().map(String::as_str) {
            Some(view) if VIEWS.contains(&view) => (view, args.get(1).map(String::as_str)),
            Some(other) => ("summary", Some(other)),
            None => ("summary", None),
        };
        let filter = filter_raw.map(str::to_lowercase);
        let matches = |text: &str| {
            filter
                .as_ref()
                .is_none_or(|needle| text.to_lowercase().contains(needle))
        };
        const MAX_ENTRIES: usize = 4096;
        match view {
            "summary" => {
                if json_mode {
                    emit_json(json!({
                        "command": "dwarf",
                        "ok": true,
                        "view": "summary",
                        "files": dwarf.files.len(),
                        "lines": dwarf.lines.len(),
                        "functions": dwarf.functions.len(),
                        "inlines": dwarf.inlines.len(),
                        "source": dwarf.source,
                        "file_names": dwarf.files,
                    }));
                    return;
                }
                print_dwarf_summary(dwarf);
                println!("files ({}):", dwarf.files.len());
                for file in dwarf.files.iter().take(32) {
                    println!("  {file}");
                }
                if dwarf.files.len() > 32 {
                    println!("  … {} more files", dwarf.files.len() - 32);
                }
                println!("functions ({}):", dwarf.functions.len());
                for function in dwarf.functions.iter().take(64) {
                    println!("  {}", format_dwarf_function(function));
                }
                if dwarf.functions.len() > 64 {
                    println!("  … {} more functions", dwarf.functions.len() - 64);
                }
                println!("inlines ({}):", dwarf.inlines.len());
                for inline in dwarf.inlines.iter().take(64) {
                    println!("  {}", format_dwarf_inline(inline));
                }
                if dwarf.inlines.len() > 64 {
                    println!("  … {} more inlines", dwarf.inlines.len() - 64);
                }
            }
            "files" => {
                let entries: Vec<&String> = dwarf
                    .files
                    .iter()
                    .filter(|file| matches(file))
                    .take(MAX_ENTRIES)
                    .collect();
                let total = dwarf.files.iter().filter(|file| matches(file)).count();
                if json_mode {
                    emit_json(json!({
                        "command": "dwarf",
                        "ok": true,
                        "view": "files",
                        "filter": filter_raw,
                        "total": total,
                        "shown": entries.len(),
                        "entries": entries,
                    }));
                } else {
                    for file in &entries {
                        println!("  {file}");
                    }
                    println!("files: {total} (shown {})", entries.len());
                }
            }
            "functions" => {
                let entries: Vec<&binary::dwarf::DwarfFunction> = dwarf
                    .functions
                    .iter()
                    .filter(|function| {
                        matches(&function.name)
                            || function
                                .linkage_name
                                .as_deref()
                                .is_some_and(|name| matches(name))
                    })
                    .take(MAX_ENTRIES)
                    .collect();
                let total = dwarf
                    .functions
                    .iter()
                    .filter(|function| {
                        matches(&function.name)
                            || function
                                .linkage_name
                                .as_deref()
                                .is_some_and(|name| matches(name))
                    })
                    .count();
                if json_mode {
                    let entries: Vec<Value> = entries
                        .iter()
                        .map(|function| dwarf_function_json(function))
                        .collect();
                    emit_json(json!({
                        "command": "dwarf",
                        "ok": true,
                        "view": "functions",
                        "filter": filter_raw,
                        "total": total,
                        "shown": entries.len(),
                        "entries": entries,
                    }));
                } else {
                    for function in &entries {
                        println!("  {}", format_dwarf_function(function));
                    }
                    println!("functions: {total} (shown {})", entries.len());
                }
            }
            "inlines" => {
                let entries: Vec<&binary::dwarf::DwarfInline> = dwarf
                    .inlines
                    .iter()
                    .filter(|inline| matches(&inline.name))
                    .take(MAX_ENTRIES)
                    .collect();
                let total = dwarf
                    .inlines
                    .iter()
                    .filter(|inline| matches(&inline.name))
                    .count();
                if json_mode {
                    let entries: Vec<Value> = entries
                        .iter()
                        .map(|inline| dwarf_inline_json(inline))
                        .collect();
                    emit_json(json!({
                        "command": "dwarf",
                        "ok": true,
                        "view": "inlines",
                        "filter": filter_raw,
                        "total": total,
                        "shown": entries.len(),
                        "entries": entries,
                    }));
                } else {
                    for inline in &entries {
                        println!("  {}", format_dwarf_inline(inline));
                    }
                    println!("inlines: {total} (shown {})", entries.len());
                }
            }
            "lines" => {
                let entries: Vec<&binary::dwarf::LineEntry> = dwarf
                    .lines
                    .iter()
                    .filter(|line| matches(&line.file))
                    .take(MAX_ENTRIES)
                    .collect();
                let total = dwarf
                    .lines
                    .iter()
                    .filter(|line| matches(&line.file))
                    .count();
                if json_mode {
                    let entries: Vec<Value> = entries
                        .iter()
                        .map(|line| {
                            json!({
                                "address": line.address,
                                "end": line.end,
                                "file": line.file,
                                "line": line.line,
                                "column": line.column,
                            })
                        })
                        .collect();
                    emit_json(json!({
                        "command": "dwarf",
                        "ok": true,
                        "view": "lines",
                        "filter": filter_raw,
                        "total": total,
                        "shown": entries.len(),
                        "entries": entries,
                    }));
                } else {
                    for line in &entries {
                        println!(
                            "  {:#x}..{:#x} {}:{}:{}",
                            line.address, line.end, line.file, line.line, line.column
                        );
                    }
                    println!("lines: {total} (shown {})", entries.len());
                }
            }
            _ => unreachable!(),
        }
    }

    pub(super) fn show_symbols(&mut self, args: &[String]) {
        let json_mode = self.json_now;
        let Some(info) = self.parsed_info_or_fail("symbols") else {
            return;
        };
        let filter_raw = args.first().map(String::as_str);
        let filter = filter_raw.map(|raw| raw.to_lowercase());
        let mut shown = 0usize;
        let total = info.symbols.len();
        let mut entries = Vec::new();
        for symbol in &info.symbols {
            let name = symbol.display_name();
            if let Some(filter) = &filter
                && !name.to_lowercase().contains(filter)
                && !symbol.name.to_lowercase().contains(filter)
            {
                continue;
            }
            if json_mode {
                entries.push(json!({
                    "address": symbol.address,
                    "name": name.as_ref(),
                    "raw_name": symbol.name,
                    "size": symbol.size,
                    "kind": symbol_kind_label(symbol.kind),
                }));
                shown += 1;
                continue;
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
        if json_mode {
            emit_json(json!({
                "command": "symbols",
                "filter": filter_raw,
                "total": total,
                "shown": shown,
                "symbols": entries,
            }));
        } else {
            println!("symbols: {total} (shown {shown})");
        }
    }

    pub(super) fn show_imports(&mut self, args: &[String]) {
        let json_mode = self.json_now;
        let Some(info) = self.parsed_info_or_fail("imports") else {
            return;
        };
        let filter_raw = args.first().map(String::as_str);
        let filter = filter_raw.map(|raw| raw.to_lowercase());
        let mut shown = 0usize;
        let total = info.imports.len();
        let mut entries = Vec::new();
        for import in &info.imports {
            let name = import.display_name();
            if let Some(filter) = &filter
                && !name.to_lowercase().contains(filter)
                && !import.name.to_lowercase().contains(filter)
            {
                continue;
            }
            if json_mode {
                entries.push(json!({
                    "name": name.as_ref(),
                    "raw_name": import.name,
                    "library": import.library,
                    "slot": import.slot,
                    "stub": import.stub,
                    "kind": symbol_kind_label(import.kind),
                }));
                shown += 1;
                continue;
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
        if json_mode {
            emit_json(json!({
                "command": "imports",
                "filter": filter_raw,
                "total": total,
                "shown": shown,
                "imports": entries,
            }));
        } else {
            println!("imports: {total} (shown {shown})");
        }
    }

    pub(super) fn show_sections(&mut self, args: &[String]) {
        let json_mode = self.json_now;
        let Some(info) = self.parsed_info_or_fail("sections") else {
            return;
        };
        let filter_raw = args.first().map(String::as_str);
        let filter = filter_raw.map(str::to_lowercase);
        let mut entries = Vec::new();
        let mut shown = 0usize;
        for section in &info.sections {
            if let Some(filter) = &filter
                && !section.name.to_lowercase().contains(filter)
            {
                continue;
            }
            shown += 1;
            if json_mode {
                entries.push(json!({
                    "name": section.name,
                    "address": section.address,
                    "offset": section.offset,
                    "size": section.size,
                    "executable": section.executable,
                    "nobits": section.nobits,
                }));
                continue;
            }
            if section.nobits {
                println!(
                    "  {:<20} {:#010x}..{:#010x} {:>8}  NOBITS",
                    section.name,
                    section.address,
                    section.address.saturating_add(section.size),
                    section.size,
                );
            } else {
                println!(
                    "  {:<20} {:#010x}..{:#010x} file {:#010x} {:>8}  {}",
                    section.name,
                    section.address,
                    section.address.saturating_add(section.size),
                    section.offset,
                    section.size,
                    if section.executable { "code" } else { "data" },
                );
            }
        }
        if json_mode {
            emit_json(json!({
                "command": "sections",
                "filter": filter_raw,
                "total": info.sections.len(),
                "shown": shown,
                "sections": entries,
            }));
        } else {
            println!("sections: {} (shown {shown})", info.sections.len());
        }
    }

    pub(super) fn show_strings(&mut self, args: &[String]) {
        let json_mode = self.json_now;
        let (min_len, filter_raw) = match args.first() {
            Some(first) => match first.parse::<usize>() {
                Ok(min_len) => (
                    min_len.clamp(1, 256),
                    args.get(1..).map(|rest| rest.join(" ")),
                ),
                Err(_) => (4usize, Some(args.join(" "))),
            },
            None => (4usize, None),
        };
        let filter = filter_raw.as_deref().map(str::to_lowercase);
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("strings", "No file open");
            return;
        };
        let len = buffer.len();
        let hits = match crate::strings::scan(
            len,
            &|offset, read_len| buffer.slice(offset, read_len),
            min_len,
        ) {
            Ok(hits) => hits,
            Err(err) => {
                self.emit_fail("strings", &format!("String scan failed: {err}"));
                return;
            }
        };
        let total = hits.len();
        let filtered: Vec<_> = hits
            .into_iter()
            .filter(|hit| {
                filter
                    .as_ref()
                    .is_none_or(|needle| hit.value.to_lowercase().contains(needle))
            })
            .collect();
        let matched = filtered.len();
        if json_mode {
            let entries: Vec<Value> = filtered
                .iter()
                .take(4096)
                .map(|hit| {
                    json!({
                        "offset": hit.offset,
                        "length": hit.length,
                        "format": hit.format.label(),
                        "value": hit.value,
                        "tags": hit.tags.iter().map(|tag| tag.label()).collect::<Vec<_>>(),
                    })
                })
                .collect();
            emit_json(json!({
                "command": "strings",
                "min_length": min_len,
                "filter": filter_raw,
                "total": total,
                "matched": matched,
                "shown": entries.len(),
                "strings": entries,
            }));
            return;
        }
        for hit in filtered.iter().take(200) {
            let tags = if hit.tags.is_empty() {
                String::new()
            } else {
                format!(
                    " [{}]",
                    hit.tags
                        .iter()
                        .map(|tag| tag.label())
                        .collect::<Vec<_>>()
                        .join(",")
                )
            };
            println!(
                "  {:#010x} {:<7} {:>4}  {:?}{tags}",
                hit.offset,
                hit.format.label(),
                hit.length,
                hit.value
            );
        }
        println!(
            "strings: {total} total, {matched} matched (shown {})",
            filtered.len().min(200)
        );
    }

    pub(super) fn show_xrefs(&mut self, args: &[String]) {
        let json_mode = self.json_now;
        let Some(raw_target) = args.first() else {
            self.emit_fail("xrefs", "Usage: xrefs <address|text|symbol> [arch] [max]");
            return;
        };
        let mut arch = disasm::Arch::default();
        let mut max_instructions = 100_000usize;
        if let Some(raw) = args.get(1) {
            if let Some(parsed_arch) = disasm::Arch::parse(raw) {
                arch = parsed_arch;
            } else if let Ok(max) = raw.parse::<usize>() {
                max_instructions = max;
            }
        }
        if let Some(raw) = args.get(2)
            && let Ok(max) = raw.parse::<usize>()
        {
            max_instructions = max;
        }
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("xrefs", "No file open");
            return;
        };
        let info = self.parse_info().ok().flatten();
        let image_base = info.as_ref().map(|info| info.image_base).unwrap_or(0);
        let sections = info
            .as_ref()
            .map(|info| {
                let executable: Vec<_> = info
                    .sections
                    .iter()
                    .filter(|section| section.executable && !section.nobits && section.size > 0)
                    .cloned()
                    .collect();
                if executable.is_empty() {
                    vec![binary::raw_section(buffer.len())]
                } else {
                    executable
                }
            })
            .unwrap_or_else(|| vec![binary::raw_section(buffer.len())]);
        let all_sections = info
            .as_ref()
            .map(|info| info.sections.clone())
            .unwrap_or_default();
        let mut targets: Vec<u64> = Vec::new();
        let mut target_label = raw_target.clone();
        if let Some(target) = parse_number(raw_target) {
            targets.push(target);
            if image_base != 0
                && let Some(rva) = target.checked_sub(image_base)
            {
                targets.push(rva);
            }
            if let Some(address) = crate::xrefs::map_offset_to_address(target, &all_sections) {
                targets.push(address);
            }
        } else {
            // Text query: match strings and symbol names.
            let needle = raw_target.to_lowercase();
            let len = buffer.len();
            if let Ok(hits) =
                crate::strings::scan(len, &|offset, read_len| buffer.slice(offset, read_len), 4)
            {
                for hit in hits
                    .into_iter()
                    .filter(|hit| hit.value.to_lowercase().contains(&needle))
                    .take(64)
                {
                    targets.push(hit.offset);
                    if let Some(address) =
                        crate::xrefs::map_offset_to_address(hit.offset, &all_sections)
                    {
                        targets.push(address);
                    }
                    target_label = hit.value;
                }
            }
            if let Some(info) = info.as_ref() {
                for symbol in info
                    .symbols
                    .iter()
                    .filter(|symbol| symbol.display_name().to_lowercase().contains(&needle))
                    .take(64)
                {
                    targets.push(symbol.address);
                    if let Some(offset) = info.address_to_offset(symbol.address) {
                        targets.push(offset);
                    }
                }
            }
        }
        targets.sort_unstable();
        targets.dedup();
        if targets.is_empty() {
            self.emit_fail(
                "xrefs",
                &format!("No address, string or symbol matches {raw_target}"),
            );
            return;
        }
        let refs = crate::xrefs::find_code_refs_with_options(
            arch,
            &sections,
            &|offset, read_len| buffer.slice(offset, read_len),
            &targets,
            8 * 1024 * 1024,
            max_instructions,
            self.options,
        );
        if json_mode {
            let entries: Vec<Value> = refs
                .iter()
                .map(|reference| {
                    json!({
                        "from": reference.address,
                        "section": reference.section_name,
                        "section_offset": reference.section_offset,
                        "text": reference.text,
                    })
                })
                .collect();
            emit_json(json!({
                "command": "xrefs",
                "target": target_label,
                "targets": targets,
                "arch": arch.label(),
                "count": entries.len(),
                "references": entries,
            }));
            return;
        }
        println!("xrefs to {} ({} reference(s)):", target_label, refs.len());
        for reference in refs.iter().take(256) {
            println!(
                "  {:#x} [{}]  {}",
                reference.address, reference.section_name, reference.text
            );
        }
        if refs.len() > 256 {
            println!("  … {} more references", refs.len() - 256);
        }
    }

    pub(super) fn show_functions(&mut self, args: &[String]) {
        let json_mode = self.json_now;
        let started = std::time::Instant::now();
        let mut arch = disasm::Arch::default();
        let mut max_instructions = 100_000usize;
        let mut index = 0usize;
        if let Some(raw) = args.first()
            && let Some(parsed_arch) = disasm::Arch::parse(raw)
        {
            arch = parsed_arch;
            index = 1;
        }
        if let Some(raw) = args.get(index)
            && let Ok(max) = raw.parse::<usize>()
        {
            max_instructions = max;
            index += 1;
        }
        let filter_raw = (index < args.len()).then(|| args[index..].join(" "));
        let filter = filter_raw.as_deref().map(str::to_lowercase);
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("functions", "No file open");
            return;
        };
        let len = buffer.len();
        let parsed = binary::parse_file(len, &|off, read_len| buffer.slice(off, read_len));
        let info = match parsed {
            Ok(mut info) => {
                if let Some(info) = info.as_mut() {
                    binary::attach_external_debug(info, self.path.as_deref());
                }
                info
            }
            Err(err) => {
                self.emit_fail("functions", &format!("Could not parse binary: {err}"));
                return;
            }
        };

        if arch == disasm::Arch::Dex {
            self.list_dex_functions(info.as_ref(), filter_raw.as_deref(), started);
            return;
        }

        // Go binaries carry exact function boundaries and file/line data in
        // pclntab; use it directly instead of recursively disassembling every
        // executable section.
        if let Some(go) = info.as_ref().and_then(|info| info.go_pclntab.as_ref()) {
            let total = go.functions.len();
            let mut entries = Vec::new();
            let mut matched = 0usize;
            for function in &go.functions {
                if let Some(filter) = &filter
                    && !function.name.to_lowercase().contains(filter)
                {
                    continue;
                }
                matched += 1;
                if json_mode {
                    if entries.len() >= 4096 {
                        continue;
                    }
                    let (file, line) = match (&function.file, function.line) {
                        (Some(file), Some(line)) => (Some(file.clone()), Some(line)),
                        _ => go
                            .line_for(function.entry)
                            .map(|line| (Some(line.file.clone()), Some(line.line)))
                            .unwrap_or((None, None)),
                    };
                    entries.push(json!({
                        "id": function.entry,
                        "name": function.name,
                        "start": function.entry,
                        "end": function.end,
                        "size": function.size(),
                        "instruction_count": null,
                        "origin": "go_pclntab",
                        "confidence": 1.0,
                        "callers": [],
                        "callees": [],
                        "source": match (file, line) {
                            (Some(file), Some(line)) => Some(json!({
                                "file": file,
                                "line": line,
                                "column": null,
                            })),
                            _ => None,
                        },
                    }));
                } else if matched <= 256 {
                    let (file, line) = match (&function.file, function.line) {
                        (Some(file), Some(line)) => (Some(file.as_str()), Some(line)),
                        _ => go
                            .line_for(function.entry)
                            .map(|line| (Some(line.file.as_str()), Some(line.line)))
                            .unwrap_or((None, None)),
                    };
                    let source = match (file, line) {
                        (Some(file), Some(line)) => format!(" @ {file}:{line}"),
                        _ => String::new(),
                    };
                    println!(
                        "  {:#x}..{:#x} {:>6} bytes  {}{source}",
                        function.entry,
                        function.end,
                        function.size(),
                        function.name,
                    );
                }
            }
            let elapsed_ms = started.elapsed().as_millis() as u64;
            if json_mode {
                emit_json(json!({
                    "command": "functions",
                    "arch": arch.label(),
                    "filter": filter_raw,
                    "source": "go_pclntab",
                    "total": total,
                    "matched": matched,
                    "shown": entries.len(),
                    "truncated": false,
                    "elapsed_ms": elapsed_ms,
                    "functions": entries,
                }));
            } else {
                let shown = matched.min(256);
                println!(
                    "functions: {total} total, {matched} matched (shown {shown}) · {elapsed_ms} ms"
                );
            }
            return;
        }

        let symbol_names: BTreeMap<u64, String> = info
            .as_ref()
            .map(binary::BinaryInfo::named_addresses)
            .unwrap_or_default();
        let user_functions = self.user_functions();
        if !json_mode {
            println!("discovering functions (max {max_instructions} instructions)...");
        }
        let Some(result) = discovery::discover_with_options_and_user_functions(
            arch,
            info.as_ref(),
            buffer,
            max_instructions,
            self.options,
            &user_functions,
        ) else {
            self.emit_fail(
                "functions",
                &format!("Recursive discovery is not available for {}", arch.label()),
            );
            return;
        };
        let summary =
            analyze_program_with_hints(&result.instructions, &symbol_names, &result.hints);
        let names: BTreeMap<u64, &str> = summary
            .functions()
            .iter()
            .map(|function| (function.id, function.name.as_str()))
            .collect();
        let dwarf = info.as_ref().and_then(|info| info.dwarf.as_ref());
        let mut entries = Vec::new();
        let mut shown = 0usize;
        let total = summary.functions().len();
        for function in summary.functions() {
            if let Some(filter) = &filter
                && !function.name.to_lowercase().contains(filter)
            {
                continue;
            }
            shown += 1;
            if json_mode {
                let source = dwarf
                    .and_then(|dwarf| dwarf.line_for(function.start))
                    .map(binary::dwarf::LineEntry::location);
                entries.push(json!({
                    "id": function.id,
                    "name": function.name,
                    "start": function.start,
                    "end": function.end,
                    "instruction_count": function.instruction_count,
                    "origin": function.origin.as_str(),
                    "confidence": function.confidence,
                    "callers": summary.call_graph.callers_of(function.id),
                    "callees": summary.call_graph.callees_of(function.id),
                    "source": source.as_ref().map(source_location_json),
                }));
                continue;
            }
            if shown > 256 {
                continue;
            }
            let callers: Vec<&str> = summary
                .call_graph
                .callers_of(function.id)
                .iter()
                .map(|id| names.get(id).copied().unwrap_or("?"))
                .collect();
            let callees: Vec<&str> = summary
                .call_graph
                .callees_of(function.id)
                .iter()
                .map(|id| names.get(id).copied().unwrap_or("?"))
                .collect();
            let source = dwarf
                .and_then(|dwarf| dwarf.line_for(function.start))
                .map(|line| format!(" @ {}:{}", line.file, line.line))
                .unwrap_or_default();
            println!(
                "  {:#x}..{:#x} {:>5} insns  {}  callers={:?} callees={:?}{source}",
                function.start,
                function.end,
                function.instruction_count,
                function.name,
                callers,
                callees,
            );
        }
        let elapsed_ms = started.elapsed().as_millis() as u64;
        if json_mode {
            emit_json(json!({
                "command": "functions",
                "arch": arch.label(),
                "filter": filter_raw,
                "source": "discovery",
                "max_instructions": max_instructions,
                "instruction_count": result.instructions.len(),
                "total": total,
                "shown": shown,
                "truncated": result.truncated,
                "elapsed_ms": elapsed_ms,
                "functions": entries,
            }));
        } else {
            if result.truncated {
                println!(
                    "WARNING: discovery truncated at {max_instructions} instructions; function list is incomplete"
                );
            }
            println!(
                "functions: {total} (shown {}) · {elapsed_ms} ms",
                shown.min(256)
            );
        }
    }

    fn list_dex_functions(
        &self,
        info: Option<&binary::BinaryInfo>,
        filter_raw: Option<&str>,
        started: std::time::Instant,
    ) {
        let json_mode = self.json_now;
        let dexes: Vec<(Option<&str>, &binary::dex::DexInfo)> =
            if let Some(dex) = info.and_then(|info| info.dex.as_ref()) {
                vec![(None, dex)]
            } else if let Some(apk) = info.and_then(|info| info.apk.as_ref()) {
                apk.dexes
                    .iter()
                    .map(|member| (Some(member.name.as_str()), &member.dex))
                    .collect()
            } else {
                Vec::new()
            };
        if dexes.is_empty() {
            self.emit_fail("functions", "File is not a DEX or APK");
            return;
        }
        let filter = filter_raw.map(str::to_lowercase);
        let total: usize = dexes.iter().map(|(_, dex)| dex.methods.len()).sum();
        let mut matched = 0usize;
        let mut entries = Vec::new();
        for (dex_name, dex) in &dexes {
            for method in &dex.methods {
                if let Some(filter) = &filter {
                    let haystack = format!(
                        "{} {} {} {}",
                        method.name, method.short_name, method.class_name, method.descriptor
                    )
                    .to_lowercase();
                    if !haystack.contains(filter) {
                        continue;
                    }
                }
                matched += 1;
                if json_mode {
                    if entries.len() >= 4096 {
                        continue;
                    }
                    entries.push(json!({
                        "id": method.code_offset,
                        "name": method.name,
                        "start": method.code_offset,
                        "end": method.code_offset.saturating_add(method.code.len() as u64),
                        "size": method.code.len(),
                        "code_size": method.code.len(),
                        "has_code": method.has_code(),
                        "instruction_count": null,
                        "origin": "dex",
                        "confidence": 1.0,
                        "callers": [],
                        "callees": [],
                        "source": null,
                        "class_name": method.class_name,
                        "short_name": method.short_name,
                        "descriptor": method.descriptor,
                        "dex": dex_name,
                    }));
                } else if matched <= 256 {
                    let location = dex_name
                        .map(|name| format!(" [{name}]"))
                        .unwrap_or_default();
                    if method.has_code() {
                        println!(
                            "  {:#x} {:>6} bytes  {}{location}",
                            method.code_offset,
                            method.code.len(),
                            method.name
                        );
                    } else {
                        println!("  {:<12}  {}{location}", "no code", method.name);
                    }
                }
            }
        }
        let elapsed_ms = started.elapsed().as_millis() as u64;
        if json_mode {
            emit_json(json!({
                "command": "functions",
                "arch": "DEX",
                "filter": filter_raw,
                "source": "dex_metadata",
                "total": total,
                "matched": matched,
                "shown": entries.len(),
                "truncated": matched > entries.len(),
                "elapsed_ms": elapsed_ms,
                "functions": entries,
            }));
        } else {
            println!(
                "functions: {total} total, {matched} matched (shown {}) · {elapsed_ms} ms",
                matched.min(256)
            );
        }
    }

    pub(super) fn show_apk(&mut self, args: &[String]) {
        let json_mode = self.json_now;
        let Some(view) = args.first().map(String::as_str) else {
            self.emit_fail(
                "apk",
                "Usage: apk entries|dexs|classes|methods|manifest [filter]",
            );
            return;
        };
        let filter_raw = (args.len() > 1).then(|| args[1..].join(" "));
        let filter = filter_raw.as_deref().map(str::to_lowercase);
        let Some(info) = self.parsed_info_or_fail("apk") else {
            return;
        };
        let Some(apk) = info.apk.as_ref() else {
            self.emit_fail("apk", "File is not an Android APK archive");
            return;
        };
        const MAX_JSON: usize = 4096;
        match view {
            "entries" => {
                let mut matched = 0usize;
                let mut entries = Vec::new();
                for entry in &apk.entries {
                    if let Some(filter) = &filter
                        && !entry.name.to_lowercase().contains(filter)
                    {
                        continue;
                    }
                    matched += 1;
                    if json_mode {
                        if entries.len() < MAX_JSON {
                            entries.push(json!({
                                "name": entry.name,
                                "compression": if entry.compression == 0 { "stored" } else { "deflate" },
                                "crc32": entry.crc32,
                                "compressed_size": entry.compressed_size,
                                "uncompressed_size": entry.uncompressed_size,
                                "local_header_offset": entry.local_header_offset,
                                "data_offset": entry.data_offset,
                                "dex": entry.is_dex(),
                                "manifest": entry.is_manifest(),
                                "directory": entry.is_directory,
                            }));
                        }
                    } else if matched <= 512 {
                        let kind = if entry.is_manifest() {
                            "manifest"
                        } else if entry.is_dex() {
                            "dex"
                        } else if entry.is_directory {
                            "dir"
                        } else {
                            "file"
                        };
                        let compression = if entry.compression == 0 {
                            "stored"
                        } else {
                            "deflate"
                        };
                        println!(
                            "  {:<8} {:<7} {:>10} bytes  {}",
                            kind, compression, entry.uncompressed_size, entry.name
                        );
                    }
                }
                if json_mode {
                    emit_json(json!({
                        "command": "apk",
                        "ok": true,
                        "view": "entries",
                        "filter": filter_raw,
                        "total": apk.entries.len(),
                        "matched": matched,
                        "shown": entries.len(),
                        "truncated": matched > entries.len(),
                        "entries": entries,
                    }));
                } else {
                    println!(
                        "apk entries: {} total, {matched} matched (shown {})",
                        apk.entries.len(),
                        matched.min(512)
                    );
                }
            }
            "dexs" => {
                let matched_members: Vec<&binary::apk::ApkDex> = apk
                    .dexes
                    .iter()
                    .filter(|member| {
                        filter
                            .as_ref()
                            .is_none_or(|needle| member.name.to_lowercase().contains(needle))
                    })
                    .collect();
                let members: Vec<Value> = matched_members
                    .iter()
                    .map(|member| {
                        json!({
                            "name": member.name,
                            "stored": member.stored,
                            "data_offset": member.data_offset,
                            "version": member.dex.version,
                            "classes": member.dex.classes.len(),
                            "methods": member.dex.methods.len(),
                            "strings": member.dex.strings.len(),
                            "types": member.dex.types.len(),
                            "fields": member.dex.fields.len(),
                        })
                    })
                    .collect();
                if json_mode {
                    emit_json(json!({
                        "command": "apk",
                        "ok": true,
                        "view": "dexs",
                        "filter": filter_raw,
                        "total": apk.dexes.len(),
                        "matched": matched_members.len(),
                        "dexs": members,
                    }));
                } else {
                    for member in &matched_members {
                        println!(
                            "  {} ({}, offset {}) DEX {} · {} classes · {} methods · {} strings",
                            member.name,
                            if member.stored { "stored" } else { "deflate" },
                            member
                                .data_offset
                                .map(|offset| format!("{offset:#x}"))
                                .unwrap_or_else(|| "-".into()),
                            member.dex.version,
                            member.dex.classes.len(),
                            member.dex.methods.len(),
                            member.dex.strings.len(),
                        );
                    }
                    println!(
                        "apk dexs: {} (matched {})",
                        apk.dexes.len(),
                        matched_members.len()
                    );
                }
            }
            "classes" => {
                let total: usize = apk
                    .dexes
                    .iter()
                    .map(|member| member.dex.classes.len())
                    .sum();
                let mut matched = 0usize;
                let mut entries = Vec::new();
                for member in &apk.dexes {
                    for class in &member.dex.classes {
                        if let Some(filter) = &filter
                            && !class.name.to_lowercase().contains(filter)
                        {
                            continue;
                        }
                        matched += 1;
                        if json_mode {
                            if entries.len() < MAX_JSON {
                                entries.push(json!({
                                    "dex": member.name,
                                    "name": class.name,
                                    "access_flags": class.access_flags,
                                    "superclass": class.superclass,
                                    "interfaces": class.interfaces,
                                    "source_file": class.source_file,
                                    "method_count": class.methods.len(),
                                }));
                            }
                        } else if matched <= 512 {
                            let source = class
                                .source_file
                                .as_deref()
                                .map(|file| format!("  source={file}"))
                                .unwrap_or_default();
                            println!(
                                "  [{}] {} ({} methods){source}",
                                member.name,
                                class.name,
                                class.methods.len()
                            );
                        }
                    }
                }
                if json_mode {
                    emit_json(json!({
                        "command": "apk",
                        "ok": true,
                        "view": "classes",
                        "filter": filter_raw,
                        "total": total,
                        "matched": matched,
                        "shown": entries.len(),
                        "truncated": matched > entries.len(),
                        "classes": entries,
                    }));
                } else {
                    println!(
                        "apk classes: {total} total, {matched} matched (shown {})",
                        matched.min(512)
                    );
                }
            }
            "methods" => {
                let total = apk.total_methods();
                let mut matched = 0usize;
                let mut entries = Vec::new();
                for member in &apk.dexes {
                    for method in &member.dex.methods {
                        if let Some(filter) = &filter {
                            let haystack = format!(
                                "{} {} {} {}",
                                method.name,
                                method.short_name,
                                method.class_name,
                                method.descriptor
                            )
                            .to_lowercase();
                            if !haystack.contains(filter) {
                                continue;
                            }
                        }
                        matched += 1;
                        if json_mode {
                            if entries.len() < MAX_JSON {
                                entries.push(json!({
                                    "dex": member.name,
                                    "name": method.name,
                                    "class_name": method.class_name,
                                    "short_name": method.short_name,
                                    "descriptor": method.descriptor,
                                    "has_code": method.has_code(),
                                    "code_offset": method.code_offset,
                                    "code_size": method.code.len(),
                                }));
                            }
                        } else if matched <= 512 {
                            if method.has_code() {
                                println!(
                                    "  [{}] {:#x} {:>5} bytes  {}",
                                    member.name,
                                    method.code_offset,
                                    method.code.len(),
                                    method.name
                                );
                            } else {
                                println!("  [{}] {:<12}  {}", member.name, "no code", method.name);
                            }
                        }
                    }
                }
                if json_mode {
                    emit_json(json!({
                        "command": "apk",
                        "ok": true,
                        "view": "methods",
                        "filter": filter_raw,
                        "total": total,
                        "matched": matched,
                        "shown": entries.len(),
                        "truncated": matched > entries.len(),
                        "methods": entries,
                    }));
                } else {
                    println!(
                        "apk methods: {total} total, {matched} matched (shown {})",
                        matched.min(512)
                    );
                }
            }
            "manifest" => {
                let Some(manifest) = apk.manifest.as_ref() else {
                    self.emit_fail("apk", "APK has no parseable binary AndroidManifest.xml");
                    return;
                };
                if json_mode {
                    emit_json(json!({
                        "command": "apk",
                        "ok": true,
                        "view": "manifest",
                        "manifest": manifest_json(manifest),
                    }));
                } else {
                    print_manifest(manifest);
                }
            }
            other => self.emit_fail(
                "apk",
                &format!(
                    "Unknown apk view: {other} (expected entries|dexs|classes|methods|manifest)"
                ),
            ),
        }
    }

    pub(super) fn show_dex(&mut self, args: &[String]) {
        let json_mode = self.json_now;
        let Some(view) = args.first().map(String::as_str) else {
            self.emit_fail("dex", "Usage: dex classes|methods|strings [filter]");
            return;
        };
        let filter_raw = (args.len() > 1).then(|| args[1..].join(" "));
        let filter = filter_raw.as_deref().map(str::to_lowercase);
        let Some(info) = self.parsed_info_or_fail("dex") else {
            return;
        };
        let Some(dex) = info.dex.as_ref() else {
            self.emit_fail(
                "dex",
                "File is not a standalone DEX file (use apk for APK archives)",
            );
            return;
        };
        const MAX_JSON: usize = 4096;
        match view {
            "classes" => {
                let mut matched = 0usize;
                let mut entries = Vec::new();
                for class in &dex.classes {
                    if let Some(filter) = &filter
                        && !class.name.to_lowercase().contains(filter)
                    {
                        continue;
                    }
                    matched += 1;
                    if json_mode {
                        if entries.len() < MAX_JSON {
                            entries.push(json!({
                                "name": class.name,
                                "access_flags": class.access_flags,
                                "superclass": class.superclass,
                                "interfaces": class.interfaces,
                                "source_file": class.source_file,
                                "method_count": class.methods.len(),
                            }));
                        }
                    } else if matched <= 512 {
                        let source = class
                            .source_file
                            .as_deref()
                            .map(|file| format!("  source={file}"))
                            .unwrap_or_default();
                        println!("  {} ({} methods){source}", class.name, class.methods.len());
                    }
                }
                if json_mode {
                    emit_json(json!({
                        "command": "dex",
                        "ok": true,
                        "view": "classes",
                        "filter": filter_raw,
                        "total": dex.classes.len(),
                        "matched": matched,
                        "shown": entries.len(),
                        "truncated": matched > entries.len(),
                        "classes": entries,
                    }));
                } else {
                    println!(
                        "dex classes: {} total, {matched} matched (shown {})",
                        dex.classes.len(),
                        matched.min(512)
                    );
                }
            }
            "methods" => {
                let mut matched = 0usize;
                let mut entries = Vec::new();
                for method in &dex.methods {
                    if let Some(filter) = &filter {
                        let haystack = format!(
                            "{} {} {} {}",
                            method.name, method.short_name, method.class_name, method.descriptor
                        )
                        .to_lowercase();
                        if !haystack.contains(filter) {
                            continue;
                        }
                    }
                    matched += 1;
                    if json_mode {
                        if entries.len() < MAX_JSON {
                            entries.push(json!({
                                "name": method.name,
                                "class_name": method.class_name,
                                "short_name": method.short_name,
                                "descriptor": method.descriptor,
                                "has_code": method.has_code(),
                                "code_offset": method.code_offset,
                                "code_size": method.code.len(),
                            }));
                        }
                    } else if matched <= 512 {
                        if method.has_code() {
                            println!(
                                "  {:#x} {:>5} bytes  {}",
                                method.code_offset,
                                method.code.len(),
                                method.name
                            );
                        } else {
                            println!("  {:<12}  {}", "no code", method.name);
                        }
                    }
                }
                if json_mode {
                    emit_json(json!({
                        "command": "dex",
                        "ok": true,
                        "view": "methods",
                        "filter": filter_raw,
                        "total": dex.methods.len(),
                        "matched": matched,
                        "shown": entries.len(),
                        "truncated": matched > entries.len(),
                        "methods": entries,
                    }));
                } else {
                    println!(
                        "dex methods: {} total, {matched} matched (shown {})",
                        dex.methods.len(),
                        matched.min(512)
                    );
                }
            }
            "strings" => {
                let filtered: Vec<&String> = dex
                    .strings
                    .iter()
                    .filter(|value| {
                        filter
                            .as_ref()
                            .is_none_or(|needle| value.to_lowercase().contains(needle))
                    })
                    .collect();
                if json_mode {
                    let values: Vec<&String> = filtered.iter().copied().take(MAX_JSON).collect();
                    emit_json(json!({
                        "command": "dex",
                        "ok": true,
                        "view": "strings",
                        "filter": filter_raw,
                        "total": dex.strings.len(),
                        "matched": filtered.len(),
                        "shown": values.len(),
                        "truncated": filtered.len() > values.len(),
                        "strings": values,
                    }));
                } else {
                    for value in filtered.iter().take(256) {
                        println!("  {value}");
                    }
                    println!(
                        "dex strings: {} total, {} matched (shown {})",
                        dex.strings.len(),
                        filtered.len(),
                        filtered.len().min(256)
                    );
                }
            }
            other => self.emit_fail(
                "dex",
                &format!("Unknown dex view: {other} (expected classes|methods|strings)"),
            ),
        }
    }

    pub(super) fn extract_entry(&mut self, args: &[String]) {
        if args.len() < 2 {
            self.emit_fail("extract", "Usage: extract <entry> <out>");
            return;
        }
        let entry_name = args[0].as_str();
        let out_raw = args[1..].join(" ");
        let out_path = match crate::util::resolve_path(&out_raw) {
            Ok(path) => path,
            Err(err) => {
                self.emit_fail("extract", &err);
                return;
            }
        };
        let Some(info) = self.parsed_info_or_fail("extract") else {
            return;
        };
        let Some(apk) = info.apk.as_ref() else {
            self.emit_fail("extract", "File is not an Android APK archive");
            return;
        };
        let Some(entry) = apk.entry(entry_name) else {
            self.emit_fail("extract", &format!("APK member not found: {entry_name}"));
            return;
        };
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("extract", "No file open");
            return;
        };
        let len = buffer.len();
        const MAX_EXTRACT_BYTES: usize = 256 * 1024 * 1024;
        let bytes = match binary::apk::extract_entry(
            len,
            &|offset, read_len| buffer.slice(offset, read_len),
            entry,
            MAX_EXTRACT_BYTES,
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.emit_fail("extract", &err);
                return;
            }
        };
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            self.emit_fail(
                "extract",
                &format!("Could not create output directory: {err}"),
            );
            return;
        }
        if let Err(err) = std::fs::write(&out_path, &bytes) {
            self.emit_fail(
                "extract",
                &format!("Could not write {}: {err}", out_path.display()),
            );
            return;
        }
        if self.json_now {
            emit_json(json!({
                "command": "extract",
                "ok": true,
                "entry": entry_name,
                "output": out_path.display().to_string(),
                "size": bytes.len(),
            }));
        } else {
            println!(
                "extracted {entry_name} -> {} ({} bytes)",
                out_path.display(),
                bytes.len()
            );
        }
    }

    pub(super) fn set_rebase(&mut self, args: &[String]) {
        match args.first().map(String::as_str) {
            Some("reset" | "off" | "none" | "clear") => {
                self.rebase = None;
                if self.json_now {
                    emit_json(json!({
                        "command": "rebase",
                        "ok": true,
                        "rebase": null,
                    }));
                } else {
                    println!("Rebase cleared");
                }
            }
            Some(raw) => match parse_number(raw) {
                Some(base) => {
                    self.rebase = Some(base);
                    if self.json_now {
                        emit_json(json!({
                            "command": "rebase",
                            "ok": true,
                            "rebase": base,
                        }));
                    } else {
                        println!("Rebased image base: {base:#x}");
                    }
                }
                None => self.emit_fail("rebase", &format!("Bad base address: {raw}")),
            },
            None => {
                let message = match self.rebase {
                    Some(base) => format!("Current rebase: {base:#x}"),
                    None => "No rebase active (use rebase <base> or rebase reset)".to_string(),
                };
                if self.json_now {
                    emit_json(json!({
                        "command": "rebase",
                        "ok": true,
                        "rebase": self.rebase,
                        "message": message,
                    }));
                } else {
                    println!("{message}");
                }
            }
        }
    }

    pub(super) fn address_info(&mut self, args: &[String]) {
        let Some(raw) = args.first() else {
            self.emit_fail("addr", "Usage: addr <value>");
            return;
        };
        let Some(value) = parse_number(raw) else {
            self.emit_fail(
                "addr",
                &format!("Bad number: {raw} (use decimal or 0x-prefixed hex)"),
            );
            return;
        };
        let Some(info) = self.parsed_info_or_fail("addr") else {
            return;
        };
        let description = info.describe_address_with_base(value, self.rebase);
        let stored_address = description
            .offset
            .and_then(|offset| info.offset_to_address(offset));
        let (source, function) = match stored_address {
            Some(address) => {
                let map = crate::source_map::SourceMap::from_binary(&info);
                (
                    map.line_for(address),
                    map.function_name(address).map(str::to_string),
                )
            }
            None => (None, None),
        };
        if self.json_now {
            emit_json(json!({
                "command": "addr",
                "ok": description.va.is_some() || description.rva.is_some() || description.offset.is_some(),
                "input": value,
                "va": description.va,
                "rva": description.rva,
                "offset": description.offset,
                "section": description.section,
                "function": function,
                "source": source.as_ref().map(source_location_json),
                "image_base": info.image_base,
                "effective_base": info.effective_image_base(self.rebase),
                "rebase": self.rebase,
            }));
        } else {
            println!("input: {value:#x}");
            println!("format: {}", info.format.label());
            println!("image base: {:#x}", info.image_base);
            if let Some(rebase) = self.rebase {
                println!("rebased base: {rebase:#x}");
            }
            if let Some(va) = description.va {
                println!("va: {va:#x}");
            } else {
                println!("va: (unmapped)");
            }
            match description.rva {
                Some(rva) => println!("rva: {rva:#x}"),
                None => println!("rva: (not used by this format)"),
            }
            match description.offset {
                Some(offset) => println!("file offset: {offset:#x} ({offset})"),
                None => println!("file offset: (unmapped)"),
            }
            if let Some(section) = description.section {
                println!("section: {section}");
            }
            if let Some(function) = &function {
                println!("function: {function}");
            }
            if let Some(source) = &source {
                println!("source: {}:{}:{}", source.file, source.line, source.column);
            }
        }
    }

    pub(super) fn convert_address(&mut self, args: &[String], to_offset: bool) {
        let json_mode = self.json_now;
        let command = if to_offset { "v2f" } else { "f2v" };
        let Some(raw) = args.first() else {
            self.emit_fail(
                command,
                &format!(
                    "Usage: {} <{}>",
                    command,
                    if to_offset { "address" } else { "file-offset" }
                ),
            );
            return;
        };
        let Some(value) = parse_number(raw) else {
            self.emit_fail(
                command,
                &format!("Bad number: {raw} (use decimal or 0x-prefixed hex)"),
            );
            return;
        };
        let Some(info) = self.parsed_info_or_fail(command) else {
            return;
        };
        if to_offset {
            match info.address_to_offset_with_base(value, self.rebase) {
                Some(offset) => {
                    if json_mode {
                        emit_json(json!({
                            "command": "v2f",
                            "ok": true,
                            "address": value,
                            "offset": offset,
                            "image_base": info.image_base,
                            "rebase": self.rebase,
                        }));
                    } else {
                        println!("{value:#x} -> file offset {offset:#x} ({offset})");
                    }
                }
                None => {
                    let message = format!("Address {value:#x} is not inside a file-backed section");
                    if json_mode {
                        emit_json(json!({
                            "command": "v2f",
                            "ok": false,
                            "address": value,
                            "offset": null,
                            "error": message,
                        }));
                    } else {
                        println!("{message}");
                    }
                }
            }
        } else {
            match info.offset_to_address(value) {
                Some(address) => {
                    let described = info.describe_offset_with_base(value, self.rebase);
                    let rva = described.as_ref().and_then(|d| d.rva);
                    let va = described.as_ref().and_then(|d| d.va);
                    if json_mode {
                        emit_json(json!({
                            "command": "f2v",
                            "ok": true,
                            "offset": value,
                            "address": address,
                            "rva": rva,
                            "va": va,
                            "image_base": info.image_base,
                            "rebase": self.rebase,
                        }));
                    } else if let Some(rva) = rva {
                        println!(
                            "file offset {value:#x} -> RVA {rva:#x} (VA {:#x})",
                            va.unwrap_or(rva)
                        );
                    } else if let Some(va) = va {
                        println!("file offset {value:#x} -> address {va:#x}");
                    } else {
                        println!("file offset {value:#x} -> address {address:#x}");
                    }
                }
                None => {
                    let message = format!("File offset {value:#x} is not inside a mapped section");
                    if json_mode {
                        emit_json(json!({
                            "command": "f2v",
                            "ok": false,
                            "offset": value,
                            "address": null,
                            "rva": null,
                            "va": null,
                            "error": message,
                        }));
                    } else {
                        println!("{message}");
                    }
                }
            }
        }
    }

    pub(super) fn syntax(&mut self, args: &[String]) {
        let show = || self.options.arm_push_pop_aliases;
        match args {
            [] => {
                if self.json_now {
                    emit_json(json!({
                        "command": "syntax",
                        "arm_push_pop_aliases": show(),
                    }));
                } else {
                    println!(
                        "ARM syntax: {}",
                        if show() {
                            "push/pop aliases"
                        } else {
                            "stmfd/ldmfd"
                        }
                    );
                }
            }
            [arch] if arch.eq_ignore_ascii_case("arm") || arch.eq_ignore_ascii_case("thumb") => {
                if self.json_now {
                    emit_json(json!({
                        "command": "syntax",
                        "arch": arch.to_ascii_lowercase(),
                        "arm_push_pop_aliases": show(),
                    }));
                } else {
                    println!(
                        "ARM syntax: {}",
                        if show() {
                            "push/pop aliases"
                        } else {
                            "stmfd/ldmfd"
                        }
                    );
                }
            }
            [arch, form]
                if arch.eq_ignore_ascii_case("arm") || arch.eq_ignore_ascii_case("thumb") =>
            {
                let aliases = match form.to_ascii_lowercase().as_str() {
                    "aliases" | "alias" | "pushpop" | "push-pop" | "push" => true,
                    "stm" | "stmldm" | "stm-ldm" | "ldm" | "raw" => false,
                    _ => {
                        self.emit_fail("syntax", "Usage: syntax [arm aliases|stm]");
                        return;
                    }
                };
                self.options.arm_push_pop_aliases = aliases;
                if self.json_now {
                    emit_json(json!({
                        "command": "syntax",
                        "arch": arch.to_ascii_lowercase(),
                        "arm_push_pop_aliases": aliases,
                    }));
                } else {
                    println!(
                        "ARM syntax: {}",
                        if aliases {
                            "push/pop aliases"
                        } else {
                            "stmfd/ldmfd"
                        }
                    );
                }
            }
            _ => self.emit_fail("syntax", "Usage: syntax [arm aliases|stm]"),
        }
    }
}
