use super::*;

impl Console {
    pub(super) fn open(&mut self, raw: &str) {
        match crate::util::resolve_path(raw) {
            Ok(path) => match DocumentBuffer::open(&path) {
                Ok(buffer) => {
                    let display_path = path.display().to_string();
                    let project_status =
                        crate::annotations::Annotations::load_checked(&path).1;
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
            self.emit_fail(
                "inspect",
                &format!("offset {offset} beyond end ({len})"),
            );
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
                        .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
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
        binary::parse_file_with_macho_slice(len, &read, selected)
    }

    pub(super) fn slice_command(&mut self, args: &[String]) {
        let json_mode = self.json_now;
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("slice", "No file open");
            return;
        };
        let len = buffer.len();
        let slices = match binary::macho::list_fat_slices(len, &|off, read_len| {
            buffer.slice(off, read_len)
        }) {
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
                            if slice.index == self.macho_slice { "* " } else { "  " },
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
                println!("rebased base: {rebase:#x} (effective {:#x})", info.effective_image_base(self.rebase));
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
        let show = || {
            self.options.arm_push_pop_aliases
        };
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
