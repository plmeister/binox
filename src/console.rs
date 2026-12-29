//! Console REPL for Binox: a text-mode interface over the same model as
//! the GUI (DocumentBuffer + decode table + disassembler).
//!
//! Commands (each line is one command):
//! - `open <path>` — open a file (repeatable; last one becomes active)
//! - `inspect [offset] [count]` — print the data-format table for bytes at
//!   the cursor (default: offset 0, count 8)
//! - `hex [offset] [count]` — print a hex dump from offset
//! - `disasm <arch> [offset] [count]` — disassemble using inst-decoders
//! - `analyze <arch> [max] [focus]` — recursively discover reachable code in
//!   executable sections and run inst-analysis (classification, functions,
//!   call graph, constants, CFG, xrefs, jump tables); CLR/JVM methods and WASM
//!   module bodies decode from their metadata; PDB files print documents/
//!   sequence points or native symbols
//! - `discover <arch> [max]` — recursively discover functions and jump tables
//! - `pdb` — show debug info/symbols for an open PDB file
//! - `dwarf [summary|files|functions|inlines|lines] [filter]` — show DWARF debug info
//! - `info [--json]` — format, entry point, image base, sections, symbol/import/PDB/DWARF counts
//! - `symbols [filter] [--json]` / `imports [filter] [--json]` — list demangled symbols/imports
//! - `v2f <address>` / `f2v <offset>` — address (VA/RVA) <-> file offset
//! - `addr <value>` — describe as VA/RVA/file offset/section
//! - `rebase <base>|reset` — override the image base for address conversions
//! - `search <text|utf16|utf16le|utf16be|hex|imm> <query>` — search contents
//! - `isearch [arch] <query>` — instruction/value search across executable sections
//! - `deps [arch] <address> [register]` — register definitions/uses reaching an instruction
//! - `struct add <file> | list | show <name> [base] | remove <name> | clear` — load, inspect and parse user-defined binary structures
//! - `patch <offset> <hex bytes>` / `nop <arch> <offset> [len]` / `save [path]` — edit and write a patched copy
//! - `--script <file>` / `--exec "<cmd>; ..."` run commands non-interactively
//! - `--json` (or a per-command `--json` suffix) emits one compact JSON object
//!   per command for `analyze`, `discover`, `info`, `symbols`, `imports`, `v2f`, `f2v`,
//!   `inspect`, `hex`, `disasm`, `open`, `pdb` and `dwarf` (NDJSON)
//! - `json [on|off]` toggles JSON output for subsequent interactive commands
//! - `quit` / `help`

use std::io::{self, BufRead, Write};

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::binary;
use crate::buffer::DocumentBuffer;
use crate::decode::decode_table;
use crate::discovery;
use crate::disasm::{self, DisasmOptions, InstructionExt};
use crate::patch;
use crate::search::{self, SearchMode};
use inst_analysis::{
    BlockId, FunctionHints, ReferenceKind, ResolvedConstant, analyze_program_with_hints,
    build_cfg, build_xrefs,
};

struct Console {
    buffer: Option<DocumentBuffer>,
    path: Option<PathBuf>,
    /// Default JSON mode (`--json` on the command line or `json on`).
    json: bool,
    /// Effective JSON mode for the command currently being executed.
    json_now: bool,
    /// Optional rebased image base/load bias for address conversion commands.
    rebase: Option<u64>,
    /// Instruction rendering options (ARM push/pop vs stm/ldm).
    options: DisasmOptions,
    /// Selected slice of a Mach-O universal binary.
    macho_slice: usize,
    /// Imported execution trace mapped to the open binary, if any.
    trace: Option<crate::trace::TraceImport>,
    /// Display path of the imported trace file, for status output.
    trace_path: Option<String>,
}

impl Console {
    fn new(json: bool, options: DisasmOptions) -> Self {
        Self {
            buffer: None,
            path: None,
            json,
            json_now: json,
            rebase: None,
            options,
            macho_slice: 0,
            trace: None,
            trace_path: None,
        }
    }

    /// User-defined function starts persisted in the open file's sidecar.
    fn user_functions(&self) -> Vec<u64> {
        self.path
            .as_deref()
            .map(crate::annotations::Annotations::load)
            .map(|annotations| annotations.function_starts().collect())
            .unwrap_or_default()
    }

    fn set_user_function(&mut self, address: u64, start: bool) {
        let Some(path) = self.path.clone() else {
            self.emit_fail("function", "No file open");
            return;
        };
        let mut annotations = crate::annotations::Annotations::load(&path);
        let changed = annotations.set_function_start(address, start);
        if changed {
            if let Err(err) = annotations.save(&path) {
                self.emit_fail("function", &format!("Could not save annotations: {err}"));
                return;
            }
        }
        if self.json_now {
            emit_json(json!({
                "command": "function",
                "ok": true,
                "address": address,
                "user_defined": start,
                "changed": changed,
            }));
        } else {
            println!(
                "{}user-defined function at {address:#x}",
                if start { "" } else { "cleared " }
            );
        }
    }

    fn emit_fail(&self, command: &str, message: &str) {
        if self.json_now {
            emit_json(json!({"command": command, "ok": false, "error": message}));
        } else {
            println!("{message}");
        }
    }

    fn open(&mut self, raw: &str) {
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

    fn inspect(&mut self, args: &[String]) {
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

    fn hex(&mut self, args: &[String]) {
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

    fn disasm(&mut self, args: &[String]) {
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

    fn analyze(&mut self, args: &[String]) {
        let arch_raw = args.first().map(|s| s.as_str()).unwrap_or("x86-64");
        let arch = match disasm::Arch::parse(arch_raw) {
            Some(arch) => arch,
            None => {
                self.emit_fail("analyze", &format!("Unknown architecture: {arch_raw}"));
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
        let json_mode = self.json_now;
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("analyze", "No file open");
            return;
        };
        let len = buffer.len();
        let parsed = binary::parse_file(len, &|off, read_len| buffer.slice(off, read_len));
        let info = match parsed {
            Ok(info) => info,
            Err(err) => {
                self.emit_fail("analyze", &format!("Could not parse binary: {err}"));
                return;
            }
        };
        let format_label = info
            .as_ref()
            .map(|info| info.format.label())
            .unwrap_or("unknown");
        let image_base = info.as_ref().map(|info| info.image_base).unwrap_or(0);

        // Standalone PDB files: report symbols and/or source debug info.
        if let Some(format) = info.as_ref().map(|info| info.format)
            && matches!(
                format,
                binary::BinaryFormat::PortablePdb | binary::BinaryFormat::NativePdb
            )
        {
            if let Some(info) = info.as_ref() {
                if json_mode {
                    emit_json(json!({
                        "command": "analyze",
                        "kind": "pdb",
                        "arch": arch.label(),
                        "format": format_label,
                        "pdb": info.pdb.as_ref().map(pdb_json),
                    }));
                } else {
                    print_pdb_info(info);
                }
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
            if !json_mode {
                println!("== CLR assembly: {} methods ==", clr.methods.len());
                if embedded_pdb.is_some() {
                    println!("source PDB: embedded");
                } else if let Some((pdb_path, _)) = &sibling_pdb {
                    println!("source PDB: {}", pdb_path.display());
                }
            }
            let mut methods_json = Vec::new();
            for method in &clr.methods {
                let mut instructions = match disasm::disassemble_with_options(
                    disasm::Arch::Clr,
                    &method.il,
                    0,
                    max_instructions,
                    self.options,
                ) {
                    Ok(instructions) => instructions,
                    Err(err) => {
                        if json_mode {
                            methods_json.push(json!({
                                "name": method.name,
                                "rva": method.rva,
                                "token": method.token,
                                "error": err,
                            }));
                        } else {
                            println!(
                                "== {} @ {:#x}: disassembly failed: {err} ==",
                                method.name, method.rva
                            );
                        }
                        continue;
                    }
                };
                if instructions.is_empty() {
                    continue;
                }
                resolve_tokens(&mut instructions, &clr.token_names);
                let mut names = BTreeMap::new();
                names.insert(0u64, method.name.clone());
                let title = format!("{} [RVA {:#x}]", method.name, method.rva);
                let mut method_json = json_mode.then(|| {
                    analysis_json(&title, 0, method.il.len(), &instructions, focus, &names, None, None, None)
                });
                if let Some(pdb) = embedded_pdb.or_else(|| {
                    sibling_pdb
                        .as_ref()
                        .and_then(|(_, info)| info.pdb.as_ref())
                }) {
                    let rid = method.token & 0x00FF_FFFF;
                    if let Some(debug) = pdb.method_info(rid) {
                        if json_mode {
                            if let Some(method_json) = method_json.as_mut() {
                                method_json["token"] = json!(method.token);
                                method_json["rva"] = json!(method.rva);
                                method_json["source"] = json!({
                                    "document": pdb.document_path(debug.document),
                                    "points": debug.points.iter().map(|point| {
                                        sequence_point_json(pdb, point)
                                    }).collect::<Vec<_>>(),
                                });
                            }
                        } else {
                            println!("  source:");
                            for point in debug.points.iter().take(16) {
                                println!("    {}", format_sequence_point(pdb, point));
                            }
                            if debug.points.len() > 16 {
                                println!("    … {} more points", debug.points.len() - 16);
                            }
                        }
                    }
                }
                if let Some(method_json) = method_json {
                    methods_json.push(method_json);
                } else {
                    print_analysis(
                        &title,
                        0,
                        method.il.len(),
                        &instructions,
                        focus,
                        &names,
                        None,
                        None,
                        None,
                    );
                }
            }
            if json_mode {
                emit_json(json!({
                    "command": "analyze",
                    "kind": "clr",
                    "arch": arch.label(),
                    "format": format_label,
                    "methods": methods_json,
                }));
            }
            return;
        }

        // Java class files: analyze each method's Code attribute bytecode.
        if arch == disasm::Arch::Jvm
            && let Some(java) = info.as_ref().and_then(|info| info.java.as_ref())
            && !java.methods.is_empty()
        {
            if !json_mode {
                println!(
                    "== Java class {}: {} methods ==",
                    java.class_name,
                    java.methods.len()
                );
            }
            let mut methods_json = Vec::new();
            for method in &java.methods {
                let mut instructions = match disasm::disassemble_with_options(
                    disasm::Arch::Jvm,
                    &method.code,
                    0,
                    max_instructions,
                    self.options,
                ) {
                    Ok(instructions) => instructions,
                    Err(err) => {
                        if json_mode {
                            methods_json.push(json!({
                                "name": method.name,
                                "code_offset": method.code_offset,
                                "error": err,
                            }));
                        } else {
                            println!(
                                "== {} @ {:#x}: disassembly failed: {err} ==",
                                method.name, method.code_offset
                            );
                        }
                        continue;
                    }
                };
                if instructions.is_empty() {
                    continue;
                }
                resolve_tokens(&mut instructions, &java.token_names);
                let mut names = BTreeMap::new();
                names.insert(0u64, method.name.clone());
                let title = format!("{} [file {:#x}]", method.name, method.code_offset);
                if json_mode {
                    methods_json.push(analysis_json(
                        &title,
                        0,
                        method.code.len(),
                        &instructions,
                        focus,
                        &names,
                        None,
                        None,
                        None,
                    ));
                } else {
                    print_analysis(
                        &title,
                        0,
                        method.code.len(),
                        &instructions,
                        focus,
                        &names,
                        None,
                        None,
                        None,
                    );
                }
            }
            if json_mode {
                emit_json(json!({
                    "command": "analyze",
                    "kind": "java",
                    "arch": arch.label(),
                    "format": format_label,
                    "class_name": java.class_name,
                    "methods": methods_json,
                }));
            }
            return;
        }

        // WebAssembly modules: decode each defined function body.
        if arch == disasm::Arch::Wasm {
            let Some(wasm) = info.as_ref().and_then(|info| info.wasm.as_ref()) else {
                self.emit_fail("analyze", "File is not a WebAssembly module");
                return;
            };
            if !json_mode {
                let module = wasm.module_name.as_deref().unwrap_or("<unnamed>");
                println!(
                    "== WebAssembly module {module}: {} functions ({} imported) ==",
                    wasm.functions.len(),
                    wasm.imported_function_count
                );
            }
            let function_names: BTreeMap<u32, String> = wasm
                .functions
                .iter()
                .map(|function| {
                    let name = function
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("wasm_func_{}", function.index));
                    (function.index, name)
                })
                .collect();
            let mut functions_json = Vec::new();
            for function in &wasm.functions {
                if function.imported {
                    continue;
                }
                let (Some(code_offset), Some(code_size)) =
                    (function.code_offset, function.code_size)
                else {
                    continue;
                };
                let display_name = function_names
                    .get(&function.index)
                    .cloned()
                    .unwrap_or_else(|| format!("wasm_func_{}", function.index));
                let code = buffer.slice(code_offset, code_size);
                let mut instructions = match disasm::disassemble_with_options(
                    disasm::Arch::Wasm,
                    &code,
                    code_offset,
                    max_instructions,
                    self.options,
                ) {
                    Ok(instructions) => instructions,
                    Err(err) => {
                        if json_mode {
                            functions_json.push(json!({
                                "function_index": function.index,
                                "name": display_name,
                                "type_index": function.type_index,
                                "code_offset": code_offset,
                                "code_size": code_size,
                                "error": err,
                            }));
                        } else {
                            println!(
                                "== {display_name} [func {} @ {code_offset:#x}]: disassembly failed: {err} ==",
                                function.index
                            );
                        }
                        continue;
                    }
                };
                if instructions.is_empty() {
                    continue;
                }
                resolve_tokens(&mut instructions, &function_names);
                let mut names = BTreeMap::new();
                names.insert(code_offset, display_name.clone());
                // The whole slice is one module function body: never split it
                // at `return`/trailing `end` closure instructions.
                let mut hints = FunctionHints::default();
                hints
                    .internal_targets
                    .extend(instructions.iter().map(|insn| insn.address_u64()));
                if json_mode {
                    let mut value = analysis_json(
                        &display_name,
                        code_offset,
                        code_size,
                        &instructions,
                        focus,
                        &names,
                        None,
                        Some(&hints),
                        None,
                    );
                    if let Some(object) = value.as_object_mut() {
                        object.insert("function_index".into(), json!(function.index));
                        object.insert("type_index".into(), json!(function.type_index));
                        object.insert("imported".into(), json!(false));
                        object.insert("code_offset".into(), json!(code_offset));
                        object.insert("code_size".into(), json!(code_size));
                        object.insert(
                            "locals".into(),
                            json!(function
                                .locals
                                .iter()
                                .map(|(count, value_type)| json!({
                                    "count": count,
                                    "type": value_type,
                                }))
                                .collect::<Vec<_>>()),
                        );
                    }
                    functions_json.push(value);
                } else {
                    let title = format!(
                        "{} [func {} @ {:#x}]",
                        display_name, function.index, code_offset
                    );
                    print_analysis(
                        &title,
                        code_offset,
                        code_size,
                        &instructions,
                        focus,
                        &names,
                        None,
                        Some(&hints),
                        None,
                    );
                }
            }
            if json_mode {
                emit_json(json!({
                    "command": "analyze",
                    "kind": "wasm",
                    "arch": arch.label(),
                    "format": format_label,
                    "module_name": wasm.module_name,
                    "function_count": wasm.functions.len(),
                    "imported_function_count": wasm.imported_function_count,
                    "functions": functions_json,
                }));
            }
            return;
        }

        let symbols = info
            .as_ref()
            .map(|info| info.symbols.clone())
            .unwrap_or_default();
        let symbol_names: BTreeMap<u64, String> = info
            .as_ref()
            .map(binary::BinaryInfo::named_addresses)
            .unwrap_or_default();
        let imports = info
            .as_ref()
            .map(|info| info.imports.clone())
            .unwrap_or_default();
        let dwarf = info.as_ref().and_then(|info| info.dwarf.as_ref());
        let sections = match info.as_ref() {
            Some(info) => {
                let mut executable: Vec<_> = info
                    .sections
                    .iter()
                    .filter(|section| section.executable && section.size > 0)
                    .cloned()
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
        let user_functions = self.user_functions();
        let discovered = discovery::discover_with_options_and_user_functions(
            arch,
            info.as_ref(),
            buffer,
            max_instructions,
            self.options,
            &user_functions,
        );
        let use_discovery = discovered
            .as_ref()
            .is_some_and(|result| !result.instructions.is_empty());
        if !json_mode {
            if !symbol_names.is_empty() {
                println!("symbols: {}", symbol_names.len());
            }
            if !imports.is_empty() {
                println!("imports: {}", imports.len());
            }
            if let Some(dwarf) = dwarf {
                print_dwarf_summary(dwarf);
            }
            if let Some(go) = info.as_ref().and_then(|info| info.go_pclntab.as_ref()) {
                print_gopclntab_summary(go);
            }
            if let Some(result) = discovered.as_ref().filter(|_| use_discovery) {
                println!(
                    "recursive discovery: {} instructions, {} functions, {} jump tables, {} roots",
                    result.instructions.len(),
                    result.functions.len(),
                    result.jump_tables.len(),
                    result.roots.len(),
                );
                for table in &result.jump_tables {
                    let targets = table
                        .targets
                        .iter()
                        .map(|target| format!("{target:#x}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!(
                        "  jump table @ {:#x}: branch {:#x}, {} byte {} entries -> [{targets}]",
                        table.table,
                        table.branch,
                        table.entry_size,
                        if table.relative { "relative" } else { "absolute" },
                    );
                }
            }
        }
        let mut sections_json = Vec::new();
        for section in sections {
            let size = section.size.min(8 * 1024 * 1024) as usize;
            let section_start = section.address;
            let section_end = section.address.saturating_add(size as u64);
            let section_instructions = use_discovery
                .then(|| {
                    discovered.as_ref().map(|result| {
                        result
                            .instructions
                            .iter()
                            .filter(|instruction| {
                                let address = instruction.address_u64();
                                address >= section_start && address < section_end
                            })
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                })
                .flatten();
            let mut hints = FunctionHints::default();
            let mut discovered_here = false;
            let instructions = if let Some(result) = discovered.as_ref().filter(|_| use_discovery)
                && let Some(section_instructions) = section_instructions
                && !section_instructions.is_empty()
            {
                let in_section = |address: &u64| *address >= section_start && *address < section_end;
                hints.starts = result
                    .hints
                    .starts
                    .iter()
                    .filter(|address| in_section(address))
                    .copied()
                    .collect();
                hints.origins = result
                    .hints
                    .origins
                    .iter()
                    .filter(|(address, _)| in_section(address))
                    .map(|(address, origins)| (*address, origins.clone()))
                    .collect();
                hints.internal_targets = result
                    .hints
                    .internal_targets
                    .iter()
                    .filter(|address| in_section(address))
                    .copied()
                    .collect();
                for function in &result.functions {
                    if in_section(&function.start) {
                        hints.starts.insert(function.start);
                        for origin in &function.candidate_origins {
                            hints
                                .origins
                                .entry(function.start)
                                .or_default()
                                .insert(*origin);
                        }
                    }
                }
                hints.split_gaps = result.hints.split_gaps;
                discovered_here = true;
                section_instructions
            } else {
                let bytes = buffer.slice(section.offset, size);
                match disasm::disassemble_with_options(
                    arch,
                    &bytes,
                    section.address,
                    max_instructions,
                    self.options,
                ) {
                    Ok(instructions) => instructions,
                    Err(err) => {
                        if json_mode {
                            sections_json.push(json!({
                                "name": section.name,
                                "base": section.address,
                                "size": size,
                                "error": err,
                            }));
                        } else {
                            println!("== {}: disassembly failed: {err} ==", section.name);
                        }
                        continue;
                    }
                }
            };
            if instructions.is_empty() {
                continue;
            }
            let hints_ref = discovered_here.then_some(&hints);
            if json_mode {
                sections_json.push(analysis_json(
                    &section.name,
                    section.address,
                    size,
                    &instructions,
                    focus,
                    &symbol_names,
                    dwarf,
                    hints_ref,
                    self.trace.as_ref(),
                ));
            } else {
                print_analysis(
                    &section.name,
                    section.address,
                    size,
                    &instructions,
                    focus,
                    &symbol_names,
                    dwarf,
                    hints_ref,
                    self.trace.as_ref(),
                );
            }
        }
        if json_mode {
            let discovery_json = match discovered.as_ref().filter(|_| use_discovery) {
                Some(result) => json!({
                    "used": true,
                    "instructions": result.instructions.len(),
                    "functions": result.functions.len(),
                    "roots": result.roots,
                    "jump_tables": result.jump_tables.iter().map(jump_table_json).collect::<Vec<_>>(),
                }),
                None => json!({
                    "used": false,
                    "instructions": 0,
                    "functions": 0,
                    "roots": Vec::<u64>::new(),
                    "jump_tables": Vec::<Value>::new(),
                }),
            };
            emit_json(json!({
                "command": "analyze",
                "kind": "binary",
                "arch": arch.label(),
                "format": format_label,
                "entry": info.as_ref().and_then(|info| info.entry),
                "image_base": image_base,
                "little_endian": info.as_ref().map_or(true, |info| info.little_endian),
                "size": len,
                "symbols": symbols.len(),
                "imports": imports.len(),
                "focus": focus,
                "dwarf": dwarf.map(dwarf_summary_json),
                "go_pclntab": info
                    .as_ref()
                    .and_then(|info| info.go_pclntab.as_ref())
                    .map(gopclntab_summary_json),
                "discovery": discovery_json,
                "sections": sections_json,
            }));
        }
    }

    fn discover(&mut self, args: &[String]) {
        let arch_raw = args.first().map(|s| s.as_str()).unwrap_or("x86-64");
        let arch = match disasm::Arch::parse(arch_raw) {
            Some(arch) => arch,
            None => {
                self.emit_fail("discover", &format!("Unknown architecture: {arch_raw}"));
                return;
            }
        };
        let max_instructions = args
            .get(1)
            .and_then(|raw| raw.parse::<usize>().ok())
            .unwrap_or(100_000);
        let json_mode = self.json_now;
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("discover", "No file open");
            return;
        };
        let len = buffer.len();
        let parsed = binary::parse_file(len, &|off, read_len| buffer.slice(off, read_len));
        let info = match parsed {
            Ok(info) => info,
            Err(err) => {
                self.emit_fail("discover", &format!("Could not parse binary: {err}"));
                return;
            }
        };
        let format_label = info
            .as_ref()
            .map(|info| info.format.label())
            .unwrap_or("unknown");
        let user_functions = self.user_functions();
        let Some(result) = discovery::discover_with_options_and_user_functions(
            arch,
            info.as_ref(),
            buffer,
            max_instructions,
            self.options,
            &user_functions,
        ) else {
            self.emit_fail(
                "discover",
                &format!(
                    "Recursive discovery is not available for {} ({format_label})",
                    arch.label()
                ),
            );
            return;
        };
        if json_mode {
            emit_json(json!({
                "command": "discover",
                "ok": true,
                "arch": arch.label(),
                "format": format_label,
                "entry": info.as_ref().and_then(|info| info.entry),
                "instruction_count": result.instructions.len(),
                "function_count": result.functions.len(),
                "jump_table_count": result.jump_tables.len(),
                "roots": result.roots,
                "functions": result.functions.iter().map(function_json).collect::<Vec<_>>(),
                "jump_tables": result.jump_tables.iter().map(jump_table_json).collect::<Vec<_>>(),
            }));
            return;
        }
        println!(
            "== recursive discovery @ {} ({format_label}, {len} bytes) ==",
            arch.label()
        );
        println!(
            "instructions: {}, functions: {}, jump tables: {}, roots: {}",
            result.instructions.len(),
            result.functions.len(),
            result.jump_tables.len(),
            result.roots.len(),
        );
        if !result.roots.is_empty() {
            let roots = result
                .roots
                .iter()
                .take(16)
                .map(|root| format!("{root:#x}"))
                .collect::<Vec<_>>()
                .join(", ");
            let more = result.roots.len().saturating_sub(16);
            if more > 0 {
                println!("roots: {roots}, … {more} more");
            } else {
                println!("roots: {roots}");
            }
        }
        println!("functions ({}):", result.functions.len());
        for function in result.functions.iter().take(64) {
            println!(
                "  [{}] {} {:#x}..{:#x} ({} insns) [{} {}%]",
                function.id,
                function.name,
                function.start,
                function.end,
                function.instruction_count,
                function.origin.as_str(),
                function.confidence,
            );
        }
        if result.functions.len() > 64 {
            println!("  … {} more functions", result.functions.len() - 64);
        }
        if !result.jump_tables.is_empty() {
            println!("jump tables ({}):", result.jump_tables.len());
            for table in &result.jump_tables {
                let targets = table
                    .targets
                    .iter()
                    .map(|target| format!("{target:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                println!(
                    "  branch {:#x} -> table {:#x} ({} byte, {}) targets [{targets}]",
                    table.branch,
                    table.table,
                    table.entry_size,
                    if table.relative { "relative" } else { "absolute" },
                );
            }
        }
    }

    fn show_pdb(&mut self) {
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

    fn parse_info(&self) -> Result<Option<binary::BinaryInfo>, String> {
        let Some(buffer) = self.buffer.as_ref() else {
            return Err("No file open".to_string());
        };
        let len = buffer.len();
        let read = |off: u64, read_len: usize| buffer.slice(off, read_len);
        let slices = binary::macho::list_fat_slices(len, &read)?;
        let selected = (!slices.is_empty()).then_some(self.macho_slice);
        binary::parse_file_with_macho_slice(len, &read, selected)
    }

    fn slice_command(&mut self, args: &[String]) {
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

    fn parsed_info_or_fail(&self, command: &str) -> Option<binary::BinaryInfo> {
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

    fn show_info(&mut self) {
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

    fn show_dwarf(&mut self, args: &[String]) {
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

    fn show_symbols(&mut self, args: &[String]) {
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

    fn show_imports(&mut self, args: &[String]) {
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

    fn set_rebase(&mut self, args: &[String]) {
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

    fn address_info(&mut self, args: &[String]) {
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

    fn search_references(&mut self, args: &[String]) {
        let Some(raw_target) = args.first() else {
            self.emit_fail("search", "Usage: search refs <address> [arch] [max]");
            return;
        };
        let Some(target) = parse_number(raw_target) else {
            self.emit_fail("search", &format!("Bad address: {raw_target}"));
            return;
        };
        let arch_raw = args.get(1).map(String::as_str).unwrap_or("x86-64");
        let Some(arch) = disasm::Arch::parse(arch_raw) else {
            self.emit_fail("search", &format!("Unknown architecture: {arch_raw}"));
            return;
        };
        let max_instructions = args
            .get(2)
            .and_then(|raw| parse_number(raw))
            .unwrap_or(100_000) as usize;
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("search", "No file open");
            return;
        };
        let info = self.parse_info().ok().flatten();
        let image_base = info.as_ref().map(|info| info.image_base).unwrap_or(0);
        let targets: Vec<u64> = [Some(target), target.checked_sub(image_base).filter(|_| image_base != 0)]
            .into_iter()
            .flatten()
            .collect();
        let sections = info
            .as_ref()
            .map(|info| {
                let mut executable: Vec<_> = info
                    .sections
                    .iter()
                    .filter(|section| section.executable && section.size > 0)
                    .cloned()
                    .collect();
                executable.sort_by_key(|section| section.offset);
                if executable.is_empty() {
                    vec![binary::raw_section(buffer.len())]
                } else {
                    executable
                }
            })
            .unwrap_or_else(|| vec![binary::raw_section(buffer.len())]);
        let mut found: Vec<(String, u64, u64, ReferenceKind)> = Vec::new();
        for section in sections {
            let take = section.size.min(8 * 1024 * 1024) as usize;
            let bytes = buffer.slice(section.offset, take);
            let base = if section.address != 0 {
                section.address
            } else {
                section.offset
            };
            let Ok(instructions) = disasm::disassemble_with_options(
                arch,
                &bytes,
                base,
                max_instructions,
                self.options,
            ) else {
                continue;
            };
            let xrefs = build_xrefs(&instructions);
            for &wanted in &targets {
                for reference in xrefs.references_to(wanted) {
                    found.push((
                        section.name.clone(),
                        reference.from,
                        reference.to,
                        reference.kind,
                    ));
                }
            }
        }
        let names = info
            .as_ref()
            .map(binary::BinaryInfo::named_addresses)
            .unwrap_or_default();
        if self.json_now {
            let entries: Vec<Value> = found
                .iter()
                .map(|(section, from, to, kind)| {
                    json!({
                        "section": section,
                        "from": from,
                        "to": to,
                        "kind": reference_kind_label(*kind),
                        "target_name": names.get(to),
                    })
                })
                .collect();
            emit_json(json!({
                "command": "search",
                "ok": true,
                "mode": "refs",
                "arch": arch.label(),
                "count": found.len(),
                "matches": entries,
            }));
        } else {
            println!(
                "{} reference(s) to {target:#x} ({}):",
                found.len(),
                arch.label()
            );
            for (section, from, to, kind) in found.iter().take(64) {
                let name = names
                    .get(to)
                    .map(|name| format!(" -> {name}"))
                    .unwrap_or_default();
                println!(
                    "  {section} from {from:#x} to {to:#x}{name} ({})",
                    reference_kind_label(*kind)
                );
            }
            if found.len() > 64 {
                println!("  … {} more references", found.len() - 64);
            }
        }
    }

    fn search(&mut self, args: &[String]) {
        let Some(mode_name) = args.first().map(String::as_str) else {
            self.emit_fail(
                "search",
                "Usage: search <text|utf16|utf16le|utf16be|hex|imm> <query>",
            );
            return;
        };
        if matches!(mode_name, "ref" | "refs" | "reference" | "references") {
            self.search_references(&args[1..]);
            return;
        }
        let rest = &args[1..];
        let mode = match mode_name {
            "text" | "utf8" => {
                let query = rest.join(" ");
                if query.is_empty() {
                    self.emit_fail("search", "Usage: search text <text>");
                    return;
                }
                SearchMode::Text(query)
            }
            "utf16" => {
                let query = rest.join(" ");
                if query.is_empty() {
                    self.emit_fail("search", "Usage: search utf16 <text>");
                    return;
                }
                SearchMode::Utf16(query)
            }
            "utf16le" => {
                let query = rest.join(" ");
                if query.is_empty() {
                    self.emit_fail("search", "Usage: search utf16le <text>");
                    return;
                }
                SearchMode::Utf16Le(query)
            }
            "utf16be" => {
                let query = rest.join(" ");
                if query.is_empty() {
                    self.emit_fail("search", "Usage: search utf16be <text>");
                    return;
                }
                SearchMode::Utf16Be(query)
            }
            "hex" => match crate::util::parse_hex_pattern(&rest.join(" ")) {
                Ok(bytes) => SearchMode::Hex(bytes),
                Err(err) => {
                    self.emit_fail("search", &err);
                    return;
                }
            },
            "imm" | "immediate" => {
                let Some(value_raw) = rest.first() else {
                    self.emit_fail("search", "Usage: search imm <value> [width] [be]");
                    return;
                };
                let Some(value) = parse_number(value_raw) else {
                    self.emit_fail("search", &format!("Bad number: {value_raw}"));
                    return;
                };
                let mut width = 0usize;
                let mut big_endian = false;
                for arg in &rest[1..] {
                    match arg.as_str() {
                        "be" | "big" => big_endian = true,
                        "le" | "little" => big_endian = false,
                        other => match other.parse::<usize>() {
                            Ok(parsed) => width = parsed,
                            Err(_) => {
                                self.emit_fail("search", &format!("Bad width/flags: {other}"));
                                return;
                            }
                        },
                    }
                }
                SearchMode::Immediate {
                    value,
                    width,
                    big_endian,
                }
            }
            other => {
                self.emit_fail(
                    "search",
                    &format!("Unknown search mode: {other} (use text, utf16, utf16le, utf16be, hex or imm)"),
                );
                return;
            }
        };
        let needles = match mode.needles() {
            Ok(needles) => needles,
            Err(err) => {
                self.emit_fail("search", &err);
                return;
            }
        };
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("search", "No file open");
            return;
        };
        let matches = search::find_matches(buffer, &needles, search::MAX_MATCHES);
        let info = self.parse_info().ok().flatten();
        let address_of = |offset: u64| {
            info.as_ref()
                .and_then(|info| info.offset_to_address(offset))
        };
        if self.json_now {
            let entries: Vec<Value> = matches
                .iter()
                .map(|&offset| {
                    json!({
                        "offset": offset,
                        "address": address_of(offset),
                    })
                })
                .collect();
            emit_json(json!({
                "command": "search",
                "ok": true,
                "mode": mode.label(),
                "query": mode.describe(),
                "count": matches.len(),
                "matches": entries,
            }));
        } else {
            println!(
                "{} match(es) for {}",
                matches.len(),
                mode.describe()
            );
            for offset in matches.iter().take(64) {
                match address_of(*offset) {
                    Some(address) => println!(
                        "  file {offset:#x}  address {address:#x}"
                    ),
                    None => println!("  file {offset:#x}"),
                }
            }
            if matches.len() > 64 {
                println!("  … {} more matches", matches.len() - 64);
            }
        }
    }

    fn patch_bytes(&mut self, args: &[String]) {
        let Some(offset_raw) = args.first() else {
            self.emit_fail("patch", "Usage: patch <offset> <hex bytes>");
            return;
        };
        let Some(offset) = parse_number(offset_raw) else {
            self.emit_fail("patch", &format!("Bad offset: {offset_raw}"));
            return;
        };
        let bytes = match crate::util::parse_hex_pattern(&args[1..].join(" ")) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.emit_fail("patch", &err);
                return;
            }
        };
        let Some(buffer) = self.buffer.as_mut() else {
            self.emit_fail("patch", "No file open");
            return;
        };
        match patch::apply_overwrite(buffer, offset, &bytes) {
            Ok(len) => {
                if self.json_now {
                    emit_json(json!({
                        "command": "patch",
                        "ok": true,
                        "offset": offset,
                        "length": len,
                        "bytes": hex_bytes(&bytes),
                        "dirty": buffer.is_dirty(),
                    }));
                } else {
                    println!("Patched {len} byte(s) at {offset:#x} (unsaved)");
                }
            }
            Err(err) => self.emit_fail("patch", &err),
        }
    }

    fn patch_nop(&mut self, args: &[String]) {
        let Some(arch_raw) = args.first() else {
            self.emit_fail("nop", "Usage: nop <arch> <offset> [length]");
            return;
        };
        let Some(arch) = disasm::Arch::parse(arch_raw) else {
            self.emit_fail("nop", &format!("Unknown architecture: {arch_raw}"));
            return;
        };
        let Some(offset_raw) = args.get(1) else {
            self.emit_fail("nop", "Usage: nop <arch> <offset> [length]");
            return;
        };
        let Some(offset) = parse_number(offset_raw) else {
            self.emit_fail("nop", &format!("Bad offset: {offset_raw}"));
            return;
        };
        let (_, instruction_width) = patch::nop_encoding(arch);
        let length = match args.get(2) {
            Some(raw) => match parse_number(raw) {
                Some(value) => value,
                None => {
                    self.emit_fail("nop", &format!("Bad length: {raw}"));
                    return;
                }
            },
            None => instruction_width as u64,
        };
        let Some(buffer) = self.buffer.as_mut() else {
            self.emit_fail("nop", "No file open");
            return;
        };
        match patch::apply_nop(buffer, arch, offset, length) {
            Ok(bytes) => {
                if self.json_now {
                    emit_json(json!({
                        "command": "nop",
                        "ok": true,
                        "arch": arch.label(),
                        "offset": offset,
                        "length": bytes.len(),
                        "bytes": hex_bytes(&bytes),
                        "dirty": buffer.is_dirty(),
                    }));
                } else {
                    println!(
                        "NOP-filled {} byte(s) at {offset:#x} for {} (unsaved)",
                        bytes.len(),
                        arch.label()
                    );
                }
            }
            Err(err) => self.emit_fail("nop", &err),
        }
    }

    fn save_buffer(&mut self, args: &[String]) {
        let path = match args.first() {
            Some(raw) => match crate::util::resolve_path(raw) {
                Ok(path) => path,
                Err(err) => {
                    self.emit_fail("save", &format!("Bad path: {err}"));
                    return;
                }
            },
            None => match self.path.clone() {
                Some(path) => path,
                None => {
                    self.emit_fail("save", "Usage: save <path> (no path is associated with this document)");
                    return;
                }
            },
        };
        let Some(buffer) = self.buffer.as_mut() else {
            self.emit_fail("save", "No file open");
            return;
        };
        match buffer.save(&path) {
            Ok(written) => {
                self.path = Some(path.clone());
                if self.json_now {
                    emit_json(json!({
                        "command": "save",
                        "ok": true,
                        "path": path.display().to_string(),
                        "bytes": written,
                    }));
                } else {
                    println!("Saved {written} byte(s) to {}", path.display());
                }
            }
            Err(err) => self.emit_fail("save", &format!("Could not save: {err}")),
        }
    }

    fn convert_address(&mut self, args: &[String], to_offset: bool) {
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

    fn syntax(&mut self, args: &[String]) {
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

    fn function_command(&mut self, args: &[String]) {
        let (clear, raw) = match args {
            [raw] => (false, raw.as_str()),
            [mode, raw] if mode == "clear" || mode == "remove" => (true, raw.as_str()),
            _ => {
                self.emit_fail("function", "Usage: function <address> | function clear <address>");
                return;
            }
        };
        let Some(address) = parse_number(raw) else {
            self.emit_fail("function", &format!("Invalid address: {raw}"));
            return;
        };
        self.set_user_function(address, !clear);
    }

    fn dependency_command(&mut self, args: &[String]) {
        if args.is_empty() {
            self.emit_fail(
                "deps",
                "Usage: deps [arch] <address> [register]  (address is instruction VA/file-offset)",
            );
            return;
        }
        let (arch, rest): (disasm::Arch, &[String]) =
            if let Some(arch) = disasm::Arch::parse(&args[0]) {
                (arch, &args[1..])
            } else {
                (disasm::Arch::default(), args)
            };
        let Some(raw_address) = rest.first() else {
            self.emit_fail("deps", "Missing instruction address");
            return;
        };
        let address = match crate::util::parse_offset(raw_address) {
            Ok(address) => address,
            Err(err) => {
                self.emit_fail("deps", &err);
                return;
            }
        };
        let filter = rest.get(1).map(String::as_str);
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("deps", "No file open");
            return;
        };
        let len = buffer.len();
        let info = self.parse_info().ok().flatten();
        let (sections, _) = crate::instruction_search::collect_sections(
            info.as_ref(),
            len,
            |offset, read_len| buffer.slice(offset, read_len),
        );
        let mut found = None;
        for section in &sections {
            let Ok(instructions) = disasm::disassemble_with_options(
                arch,
                &section.bytes,
                section.address,
                crate::instruction_search::DEFAULT_MAX_INSTRUCTIONS,
                self.options,
            ) else {
                continue;
            };
            if let Some(index) = instructions
                .iter()
                .position(|insn| insn.address_u64() == address)
            {
                let snapshot = crate::dependencies::snapshot_for_instruction(
                    &instructions,
                    index,
                    filter,
                );
                if let Some(snapshot) = snapshot {
                    found = Some((section.name.clone(), snapshot));
                    break;
                }
            }
        }
        let Some((section_name, snapshot)) = found else {
            self.emit_fail(
                "deps",
                &format!(
                    "No decoded {} instruction at {address:#x}; provide the address used by disassembly (section VA for mapped binaries, file offset for raw files)",
                    arch.label()
                ),
            );
            return;
        };
        if self.json_now {
            let mut value = snapshot.to_json();
            if let Some(object) = value.as_object_mut() {
                object.insert("arch".into(), json!(arch.label()));
                object.insert("section".into(), json!(section_name));
            }
            emit_json(value);
        } else {
            println!(
                "{} {:#x}  {}  [reads: {} | writes: {}]",
                arch.label(),
                snapshot.selected_address,
                snapshot.selected_text,
                if snapshot.reads.is_empty() {
                    "-".to_string()
                } else {
                    snapshot.reads.join(", ")
                },
                if snapshot.writes.is_empty() {
                    "-".to_string()
                } else {
                    snapshot.writes.join(", ")
                }
            );
            if !snapshot.filter_matched {
                println!(
                    "  register filter '{}' did not match any register in {}",
                    snapshot.filter.as_deref().unwrap_or(""),
                    section_name
                );
            }
            let print_links = |title: &str, links: &[crate::dependencies::DependencyLink]| {
                println!("  {title}: {}", links.len());
                for link in links {
                    println!(
                        "    {:#010x}  {:<8}  {}{}",
                        link.address,
                        link.register,
                        link.text,
                        if link.branch_merge { "  [merge]" } else { "" }
                    );
                }
            };
            print_links("definitions reaching selected uses", &snapshot.backward);
            print_links("uses reached by selected writes", &snapshot.forward);
            print_links("overwritten definitions", &snapshot.overwritten);
        }
    }

    fn compare_command(&mut self, args: &[String]) {
        if args.is_empty() {
            self.emit_fail("compare", "Usage: compare <other-file>");
            return;
        }
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("compare", "No file open");
            return;
        };
        let raw_path = args.join(" ");
        let other_path = match crate::util::resolve_path(&raw_path) {
            Ok(path) => path,
            Err(err) => {
                self.emit_fail("compare", &err);
                return;
            }
        };
        let other_buffer = match DocumentBuffer::open(&other_path) {
            Ok(buffer) => buffer,
            Err(err) => {
                self.emit_fail(
                    "compare",
                    &format!("Could not open {}: {err}", other_path.display()),
                );
                return;
            }
        };
        let first_label = self
            .path
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "current buffer".to_string());
        let second_label = other_path.display().to_string();
        let first_info = self.parse_info().ok().flatten();
        let second_info = crate::compare::parse_buffer_info(&other_buffer).ok().flatten();
        let comparison = crate::compare::compare_buffers(
            &first_label,
            buffer,
            first_info.as_ref(),
            &second_label,
            &other_buffer,
            second_info.as_ref(),
        );
        if self.json_now {
            emit_json(comparison.to_json());
            return;
        }
        println!(
            "{} vs {} — {}",
            first_label,
            second_label,
            crate::compare::summary_line(&comparison)
        );
        for section in &comparison.sections {
            if section.status != crate::compare::SectionStatus::Identical {
                println!(
                    "  section {:<20} {:<9} {} change(s){}",
                    section.name,
                    section.status.label(),
                    section.changes.len(),
                    if section.executable { "  [code]" } else { "" }
                );
            }
        }
        for change in &comparison.changes {
            println!("  {}", crate::compare::change_label(change));
        }
    }

    fn instruction_search_command(&mut self, args: &[String]) {
        if args.is_empty() {
            self.emit_fail(
                "isearch",
                "Usage: isearch [arch] <imm <value> [width=<bits>] | seq <insn> | <insn> ... | reg <register> [read|write|readwrite] | target <address> [any|call|branch]> [reads:<reg>] [writes:<reg>]",
            );
            return;
        }
        let (arch, query_args): (disasm::Arch, &[String]) =
            if let Some(arch) = disasm::Arch::parse(&args[0]) {
                if args.len() < 2 {
                    self.emit_fail("isearch", "Missing instruction search query");
                    return;
                }
                (arch, &args[1..])
            } else {
                (disasm::Arch::default(), args)
            };
        let raw_query = query_args.join(" ");
        let query = match crate::instruction_search::InstructionQuery::parse(&raw_query) {
            Ok(query) => query,
            Err(err) => {
                self.emit_fail("isearch", &err);
                return;
            }
        };
        let Some(buffer) = self.buffer.as_ref() else {
            self.emit_fail("isearch", "No file open");
            return;
        };
        let len = buffer.len();
        let info = self.parse_info().ok().flatten();
        let (sections, _) = crate::instruction_search::collect_sections(
            info.as_ref(),
            len,
            |offset, read_len| buffer.slice(offset, read_len),
        );
        let report = crate::instruction_search::search_sections(
            arch,
            &sections,
            &query,
            self.options,
            crate::instruction_search::SearchLimits::default(),
        );
        if self.json_now {
            emit_json(report.to_json());
        } else {
            println!(
                "{} {}: {} match(es) · scanned {} instruction(s) in {} section(s){}",
                report.arch,
                report.query,
                report.hits.len(),
                report.instructions_scanned,
                report.sections_scanned,
                if report.truncated { " (truncated)" } else { "" }
            );
            for error in &report.errors {
                println!("  warning: {error}");
            }
            for hit in &report.hits {
                println!(
                    "  {:>10}  {:>2}  {:<40}  {}",
                    format!("{:#x}", hit.address),
                    hit.size,
                    hit.text,
                    hit.detail
                );
            }
        }
    }

    fn structure_command(&mut self, args: &[String]) {
        let Some(sub) = args.first().map(String::as_str) else {
            self.emit_fail(
                "struct",
                "Usage: struct add <file> | list | show <name> [base] | remove <name> | clear",
            );
            return;
        };
        match sub {
            "add" | "load" => {
                let raw_path = args[1..].join(" ");
                if raw_path.trim().is_empty() {
                    self.emit_fail("struct", "Usage: struct add <file.json>");
                    return;
                }
                let path = match crate::util::resolve_path(&raw_path) {
                    Ok(path) => path,
                    Err(err) => {
                        self.emit_fail("struct", &err);
                        return;
                    }
                };
                let text = match std::fs::read_to_string(&path) {
                    Ok(text) => text,
                    Err(err) => {
                        self.emit_fail(
                            "struct",
                            &format!("Could not read {}: {err}", path.display()),
                        );
                        return;
                    }
                };
                let defs = match crate::structures::parse_structure_json(&text) {
                    Ok(defs) => defs,
                    Err(err) => {
                        self.emit_fail("struct", &err);
                        return;
                    }
                };
                let Some(doc_path) = self.path.clone() else {
                    self.emit_fail("struct", "No file open (structures are stored in its sidecar)");
                    return;
                };
                let mut annotations = crate::annotations::Annotations::load(&doc_path);
                let mut names = Vec::new();
                let mut changed = false;
                for def in &defs {
                    changed |= annotations.set_structure(def);
                    names.push(def.name.clone());
                }
                if changed {
                    if let Err(err) = annotations.save(&doc_path) {
                        self.emit_fail("struct", &format!("Could not save annotations: {err}"));
                        return;
                    }
                }
                if self.json_now {
                    emit_json(json!({
                        "command": "struct",
                        "ok": true,
                        "action": "add",
                        "structures": names,
                        "changed": changed,
                        "source": path.display().to_string(),
                    }));
                } else {
                    println!(
                        "Loaded {} structure definition(s) from {}: {}",
                        names.len(),
                        path.display(),
                        names.join(", ")
                    );
                }
            }
            "list" | "ls" => {
                let Some(doc_path) = self.path.clone() else {
                    self.emit_fail("struct", "No file open");
                    return;
                };
                let annotations = crate::annotations::Annotations::load(&doc_path);
                let names: Vec<String> = annotations.structures().keys().cloned().collect();
                if self.json_now {
                    let items: Vec<Value> = annotations
                        .structures()
                        .iter()
                        .map(|(name, value)| {
                            let fields = value
                                .get("fields")
                                .and_then(Value::as_array)
                                .map(Vec::len)
                                .unwrap_or(0);
                            json!({"name": name, "fields": fields})
                        })
                        .collect();
                    emit_json(json!({
                        "command": "struct",
                        "ok": true,
                        "action": "list",
                        "structures": items,
                    }));
                } else if names.is_empty() {
                    println!("No structure definitions in the sidecar");
                } else {
                    for (name, value) in annotations.structures() {
                        let fields = value
                            .get("fields")
                            .and_then(Value::as_array)
                            .map(Vec::len)
                            .unwrap_or(0);
                        println!("{name} ({fields} field(s))");
                    }
                }
            }
            "show" | "parse" => {
                let Some(name) = args.get(1) else {
                    self.emit_fail("struct", "Usage: struct show <name> [base_offset]");
                    return;
                };
                let base = match args.get(2) {
                    Some(raw) => match crate::util::parse_offset(raw) {
                        Ok(base) => base,
                        Err(err) => {
                            self.emit_fail("struct", &err);
                            return;
                        }
                    },
                    None => 0,
                };
                let Some(doc_path) = self.path.clone() else {
                    self.emit_fail("struct", "No file open");
                    return;
                };
                let annotations = crate::annotations::Annotations::load(&doc_path);
                let def = match annotations.structure_def(name) {
                    Ok(Some(def)) => def,
                    Ok(None) => {
                        self.emit_fail("struct", &format!("No structure named '{name}'"));
                        return;
                    }
                    Err(err) => {
                        self.emit_fail("struct", &err);
                        return;
                    }
                };
                let info = self.parse_info().ok().flatten();
                let len = self.buffer.as_ref().map(DocumentBuffer::len).unwrap_or(0);
                let rebase = self.rebase;
                let resolver = |space, target| {
                    crate::structures::resolve_reference(
                        info.as_ref(),
                        len,
                        rebase,
                        space,
                        target,
                    )
                };
                let parsed = {
                    let Some(buffer) = self.buffer.as_ref() else {
                        self.emit_fail("struct", "No file open");
                        return;
                    };
                    crate::structures::parse_structure_with(
                        &def,
                        base,
                        len,
                        |offset, read_len| {
                            let end = offset.checked_add(read_len as u64)?;
                            (end <= len).then(|| buffer.slice(offset, read_len))
                        },
                        &resolver,
                    )
                };
                if self.json_now {
                    let mut value = parsed.to_json();
                    if let Value::Object(ref mut object) = value {
                        object.insert("command".into(), Value::String("struct".into()));
                        object.insert("ok".into(), Value::Bool(true));
                        object.insert("action".into(), Value::String("show".into()));
                    }
                    emit_json(value);
                } else {
                    println!(
                        "{} @ {:#x} ({} bytes{})",
                        parsed.name,
                        parsed.base_offset,
                        parsed.size,
                        if parsed.truncated { ", truncated" } else { "" }
                    );
                    for field in &parsed.fields {
                        print_parsed_field(field, 0);
                    }
                }
            }
            "remove" | "delete" | "rm" => {
                let Some(name) = args.get(1) else {
                    self.emit_fail("struct", "Usage: struct remove <name>");
                    return;
                };
                let Some(doc_path) = self.path.clone() else {
                    self.emit_fail("struct", "No file open");
                    return;
                };
                let mut annotations = crate::annotations::Annotations::load(&doc_path);
                let removed = annotations.remove_structure(name);
                if removed {
                    if let Err(err) = annotations.save(&doc_path) {
                        self.emit_fail("struct", &format!("Could not save annotations: {err}"));
                        return;
                    }
                }
                if self.json_now {
                    emit_json(json!({
                        "command": "struct",
                        "ok": true,
                        "action": "remove",
                        "name": name,
                        "removed": removed,
                    }));
                } else if removed {
                    println!("Removed structure '{name}'");
                } else {
                    println!("No structure named '{name}'");
                }
            }
            "clear" => {
                let Some(doc_path) = self.path.clone() else {
                    self.emit_fail("struct", "No file open");
                    return;
                };
                let mut annotations = crate::annotations::Annotations::load(&doc_path);
                let cleared = annotations.clear_structures();
                if cleared {
                    if let Err(err) = annotations.save(&doc_path) {
                        self.emit_fail("struct", &format!("Could not save annotations: {err}"));
                        return;
                    }
                }
                if self.json_now {
                    emit_json(json!({
                        "command": "struct",
                        "ok": true,
                        "action": "clear",
                        "cleared": cleared,
                    }));
                } else if cleared {
                    println!("Cleared all structure definitions");
                } else {
                    println!("No structure definitions to clear");
                }
            }
            other => {
                self.emit_fail(
                    "struct",
                    &format!(
                        "Unknown struct subcommand '{other}'. Usage: struct add <file> | list | show <name> [base] | remove <name> | clear"
                    ),
                );
            }
        }
    }

    fn project_command(&self) {
        let Some(path) = self.path.as_deref() else {
            self.emit_fail("project", "No file open");
            return;
        };
        let (annotations, status) = crate::annotations::Annotations::load_checked(path);
        let counts = json!({
            "labels": annotations.label_count(),
            "notes": annotations.note_count(),
            "tags": annotations.tag_count(),
            "functions": annotations.function_count(),
            "structures": annotations.structure_count(),
            "interpretations": annotations.interpretation_count(),
        });
        if self.json_now {
            let mut value = status.json();
            if let Some(object) = value.as_object_mut() {
                object.insert("command".into(), json!("project"));
                object.insert("ok".into(), json!(true));
                object.insert(
                    "path".into(),
                    json!(path.display().to_string()),
                );
                object.insert(
                    "sidecar".into(),
                    json!(crate::annotations::Annotations::sidecar_path(path).display().to_string()),
                );
                object.insert("status".into(), json!(status.label()));
                object.insert("counts".into(), counts);
            }
            emit_json(value);
        } else {
            println!(
                "Project {}: {}",
                crate::annotations::Annotations::sidecar_path(path).display(),
                status.label()
            );
            if let Some(warning) = status.warning() {
                println!("warning: {warning}");
            }
            println!(
                "  {} label(s), {} note(s), {} tag(s), {} function(s), {} structure(s), {} interpretation(s){}",
                annotations.label_count(),
                annotations.note_count(),
                annotations.tag_count(),
                annotations.function_count(),
                annotations.structure_count(),
                annotations.interpretation_count(),
                if status.applied() { "" } else { " (not applied)" }
            );
        }
    }

    fn trace_command(&mut self, args: &[String]) {
        let action = args.first().map(String::as_str).unwrap_or("show");
        let json_mode = self.json_now;
        match action {
            "import" | "load" => {
                let raw_path = args.get(1..).unwrap_or(&[]).join(" ");
                if raw_path.trim().is_empty() {
                    self.emit_fail("trace", "Usage: trace import <trace.json>");
                    return;
                }
                let path = match crate::util::resolve_path(&raw_path) {
                    Ok(path) => path,
                    Err(err) => {
                        self.emit_fail("trace", &format!("Bad trace path: {err}"));
                        return;
                    }
                };
                let contents = match std::fs::read_to_string(&path) {
                    Ok(contents) => contents,
                    Err(err) => {
                        self.emit_fail("trace", &format!("Could not read trace {}: {err}", path.display()));
                        return;
                    }
                };
                let parsed = match crate::trace::ParsedTrace::parse(&contents) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        self.emit_fail("trace", &format!("Invalid trace: {err}"));
                        return;
                    }
                };
                let (sections, image_base) = match self.buffer.as_ref() {
                    Some(buffer) => {
                        let len = buffer.len();
                        match self.parse_info() {
                            Ok(Some(info)) => {
                                let sections = if info.sections.is_empty() {
                                    vec![binary::raw_section(len)]
                                } else {
                                    info.sections
                                };
                                (sections, info.image_base)
                            }
                            Ok(None) => (vec![binary::raw_section(len)], 0),
                            Err(err) => {
                                self.emit_fail("trace", &format!("Could not parse binary: {err}"));
                                return;
                            }
                        }
                    }
                    None => {
                        self.emit_fail("trace", "No file open");
                        return;
                    }
                };
                let import = crate::trace::map_trace(&parsed, &sections, image_base);
                let summary = crate::trace::summary_json(&import);
                let status = import.status_line();
                let incomplete = import.summary.is_incomplete();
                self.trace = Some(import);
                self.trace_path = Some(path.display().to_string());
                if json_mode {
                    emit_json(json!({
                        "command": "trace",
                        "ok": true,
                        "action": "import",
                        "path": path.display().to_string(),
                        "status": status,
                        "incomplete": incomplete,
                        "summary": summary,
                    }));
                } else {
                    println!("{status}");
                    if incomplete {
                        println!("warning: incomplete trace — unmapped events were skipped");
                    }
                }
            }
            "clear" => {
                let had_trace = self.trace.take().is_some();
                self.trace_path = None;
                if json_mode {
                    emit_json(json!({
                        "command": "trace",
                        "ok": true,
                        "action": "clear",
                        "cleared": had_trace,
                    }));
                } else if had_trace {
                    println!("Cleared execution trace");
                } else {
                    println!("No execution trace loaded");
                }
            }
            "show" | "status" => {
                if let Some(trace) = self.trace.as_ref() {
                    let status = trace.status_line();
                    if json_mode {
                        emit_json(json!({
                            "command": "trace",
                            "ok": true,
                            "loaded": true,
                            "path": self.trace_path,
                            "status": status,
                            "incomplete": trace.summary.is_incomplete(),
                            "summary": crate::trace::summary_json(trace),
                        }));
                    } else {
                        if let Some(path) = &self.trace_path {
                            println!("trace: {path}");
                        }
                        println!("{status}");
                    }
                } else if json_mode {
                    emit_json(json!({
                        "command": "trace",
                        "ok": true,
                        "loaded": false,
                    }));
                } else {
                    println!("No execution trace loaded");
                }
            }
            other => self.emit_fail(
                "trace",
                &format!("Unknown trace subcommand '{other}'. Usage: trace import <trace.json> | show | clear"),
            ),
        }
    }

    fn help(&self) {
        let lines = [
            "  open <path>      open a file",
            "  inspect [off] [n]  print the data-format table for bytes at off (default 0, 8)",
            "  hex [off] [n]   print a hex dump from off (default 0, 16)",
            "  disasm <arch> [off] [n]  disassemble (archs: x86-16, x86-32, x86-64, arm, thumb, arm64, rv32, rv64, clr, jvm, wasm)",
            "  analyze <arch> [max] [focus]  recursively discover code and print classification, functions, call graph, constants, CFG, xrefs, jump tables",
            "  discover <arch> [max]  recursively discover reachable functions and jump tables",
            "  function <address> | function clear <address>  define/remove a user function boundary in the sidecar",
            "  isearch [arch] <imm|seq|reg|target ...>  search decoded instructions and values",
            "  deps [arch] <address> [register]  show register definitions/uses and overwritten values for an instruction",
            "  struct add <file.json> | list | show <name> [base] | remove <name> | clear  user-defined structures",
            "  project          show persistent-project verification status, fingerprint and stored data counts",
            "  trace import <trace.json> | show | clear  import an execution trace and overlay coverage on disassembly/CFG",
            "  compare <other-file>  diff current bytes and named sections against another file",
            "  pdb              show PDB documents/sequence points or native symbols",
            "  dwarf [summary|files|functions|inlines|lines] [filter]  show DWARF debug info",
            "  info             show format, image base, sections, symbols/imports/PDB/DWARF counts",
            "  symbols [filter]  list symbols (demangled), optionally substring-filtered",
            "  imports [filter]  list imports with library, slot and PLT stub",
            "  v2f <address>    address (VA/RVA) -> file offset",
            "  f2v <offset>     file offset -> address (RVA/VA for PE)",
            "  addr <value>     describe value as VA, RVA, file offset and section",
            "  rebase <base>|reset  set/clear an image base override for v2f/f2v/addr",
            "  search text|utf16|utf16le|utf16be <text>  find encoded text",
            "  search hex <bytes>  find raw bytes (e.g. DE AD BE EF)",
            "  search imm <value> [1|2|4|8] [be]  find an immediate in LE/BE",
            "  search refs <addr> [arch] [max]  find instructions referencing an address",
            "  patch <offset> <hex bytes>  overwrite bytes (undoable, unsaved)",
            "  nop <arch> <offset> [length]  NOP-fill bytes/instructions for arch",
            "  save [path]      save the edited buffer atomically",
            "  syntax [arm aliases|stm]  show/set instruction syntax (stm = stmfd/ldmfd instead of push/pop)",
            "  json [on|off]    toggle JSON output for subsequent commands",
            "  (append --json to supported commands or pass --json globally for NDJSON)",
            "  quit",
        ];
        if self.json_now {
            emit_json(json!({"command": "help", "commands": lines.to_vec()}));
        } else {
            println!("Commands:");
            for line in lines {
                println!("{line}");
            }
        }
    }
}

fn emit_json(value: Value) {
    println!("{value}");
}

fn print_parsed_field(field: &crate::structures::ParsedField, depth: usize) {
    let indent = "  ".repeat(depth);
    let mut line = format!(
        "{indent}{:#010x} {:>4}  {:<14} {:<24} = {}",
        field.offset, field.size, field.type_name, field.name, field.display
    );
    if let Some(reference) = &field.reference {
        match reference.resolved_offset {
            Some(offset) => {
                line.push_str(&format!(" -> {} {}", reference.space.label(), crate::util::hex_offset(offset)));
            }
            None => {
                line.push_str(&format!(" -> {} (unresolved)", reference.space.label()));
            }
        }
    }
    if field.truncated {
        line.push_str(" [truncated]");
    }
    if let Some(error) = &field.error {
        line.push_str(&format!(" ({error})"));
    }
    println!("{line}");
    for child in &field.children {
        print_parsed_field(child, depth + 1);
    }
}

fn symbol_kind_label(kind: binary::SymbolKind) -> &'static str {
    match kind {
        binary::SymbolKind::Function => "function",
        binary::SymbolKind::Object => "object",
        binary::SymbolKind::Other => "other",
    }
}

fn constant_source_label(source: inst_analysis::ConstantSource) -> &'static str {
    match source {
        inst_analysis::ConstantSource::Immediate => "immediate",
        inst_analysis::ConstantSource::BranchTarget => "branch-target",
        inst_analysis::ConstantSource::MemoryPcRelative => "pc-relative",
        inst_analysis::ConstantSource::MemoryAbsolute => "absolute",
        inst_analysis::ConstantSource::Metadata => "metadata",
    }
}

fn reference_kind_label(kind: ReferenceKind) -> &'static str {
    match kind {
        ReferenceKind::BranchTarget => "branch",
        ReferenceKind::CallTarget => "call",
        ReferenceKind::MemoryAddress => "memory",
        ReferenceKind::Constant => "constant",
        ReferenceKind::String => "string",
        ReferenceKind::Metadata => "metadata",
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn pdb_summary_json(pdb: &binary::pdb::PdbInfo) -> Value {
    json!({
        "kind": match pdb.kind {
            binary::pdb::PdbKind::Portable => "portable",
            binary::pdb::PdbKind::Native => "native",
        },
        "documents": pdb.documents.len(),
        "methods": pdb.methods.len(),
        "sections": pdb.sections.len(),
    })
}

fn wasm_summary_json(wasm: &binary::wasm::WasmInfo) -> Value {
    let functions: Vec<Value> = wasm
        .functions
        .iter()
        .map(|function| {
            json!({
                "index": function.index,
                "name": function.name,
                "type_index": function.type_index,
                "imported": function.imported,
                "code_offset": function.code_offset,
                "code_size": function.code_size,
                "locals": function
                    .locals
                    .iter()
                    .map(|(count, value_type)| {
                        json!({"count": count, "type": value_type})
                    })
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    let exports: Vec<Value> = wasm
        .exports
        .iter()
        .map(|export| {
            json!({
                "name": export.name,
                "kind": export.kind.label(),
                "index": export.index,
            })
        })
        .collect();
    json!({
        "module_name": wasm.module_name,
        "types": wasm.types.len(),
        "imported_functions": wasm.imported_function_count,
        "functions": functions,
        "exports": exports,
    })
}

fn dwarf_summary_json(dwarf: &binary::dwarf::DwarfInfo) -> Value {
    json!({
        "files": dwarf.files.len(),
        "lines": dwarf.lines.len(),
        "functions": dwarf.functions.len(),
        "inlines": dwarf.inlines.len(),
    })
}

fn print_dwarf_summary(dwarf: &binary::dwarf::DwarfInfo) {
    println!(
        "dwarf: {} files, {} lines, {} functions, {} inlines",
        dwarf.files.len(),
        dwarf.lines.len(),
        dwarf.functions.len(),
        dwarf.inlines.len()
    );
}

fn gopclntab_summary_json(go: &binary::gopclntab::GoPclntabInfo) -> Value {
    json!({
        "version": go.version.label(),
        "text_start": go.text_start,
        "files": go.files.len(),
        "lines": go.lines.len(),
        "functions": go.functions.len(),
    })
}

fn print_gopclntab_summary(go: &binary::gopclntab::GoPclntabInfo) {
    println!(
        "go pclntab: {} · {} files, {} lines, {} functions",
        go.version.label(),
        go.files.len(),
        go.lines.len(),
        go.functions.len(),
    );
}

fn source_location_json(location: &binary::dwarf::SourceLocation) -> Value {
    json!({
        "file": location.file,
        "line": location.line,
        "column": location.column,
    })
}

fn dwarf_function_json(function: &binary::dwarf::DwarfFunction) -> Value {
    json!({
        "name": function.name,
        "linkage_name": function.linkage_name,
        "low_pc": function.low_pc,
        "high_pc": function.high_pc,
        "decl_file": function.decl_file,
        "decl_line": function.decl_line,
    })
}

fn dwarf_inline_json(inline: &binary::dwarf::DwarfInline) -> Value {
    json!({
        "name": inline.name,
        "linkage_name": inline.linkage_name,
        "low_pc": inline.low_pc,
        "high_pc": inline.high_pc,
        "call_file": inline.call_file,
        "call_line": inline.call_line,
        "call_column": inline.call_column,
    })
}

fn format_dwarf_function(function: &binary::dwarf::DwarfFunction) -> String {
    let mut text = format!(
        "{:#x}..{:#x} {}",
        function.low_pc, function.high_pc, function.name
    );
    if let Some(linkage) = function.linkage_name.as_deref()
        && linkage != function.name
    {
        text.push_str(&format!(" [{linkage}]"));
    }
    if let Some(file) = &function.decl_file {
        text.push_str(&format!(" @ {file}"));
        if let Some(line) = function.decl_line {
            text.push_str(&format!(":{line}"));
        }
    } else if let Some(line) = function.decl_line {
        text.push_str(&format!(" @ line {line}"));
    }
    text
}

fn format_dwarf_inline(inline: &binary::dwarf::DwarfInline) -> String {
    let mut text = format!(
        "{:#x}..{:#x} {}",
        inline.low_pc, inline.high_pc, inline.name
    );
    if let Some(file) = &inline.call_file {
        text.push_str(&format!(" called at {file}"));
        if let Some(line) = inline.call_line {
            text.push_str(&format!(":{line}"));
        }
        if let Some(column) = inline.call_column {
            text.push_str(&format!(":{column}"));
        }
    } else if let Some(line) = inline.call_line {
        text.push_str(&format!(" called at line {line}"));
    }
    text
}

fn sequence_point_json(
    pdb: &binary::pdb::PdbInfo,
    point: &binary::pdb::SequencePoint,
) -> Value {
    json!({
        "il_offset": point.il_offset,
        "document": point.document,
        "source": pdb.document_path(point.document),
        "start_line": point.start_line,
        "start_column": point.start_column,
        "end_line": point.end_line,
        "end_column": point.end_column,
        "hidden": point.hidden,
    })
}

fn pdb_json(pdb: &binary::pdb::PdbInfo) -> Value {
    let documents: Vec<Value> = pdb
        .documents
        .iter()
        .enumerate()
        .map(|(index, document)| {
            json!({
                "row": index + 1,
                "path": document.path,
                "hash_algorithm": document.hash_algorithm,
                "hash": hex_bytes(&document.hash),
                "language": document.language,
            })
        })
        .collect();
    let methods: Vec<Value> = pdb
        .methods
        .iter()
        .map(|method| {
            json!({
                "method_index": method.method_index,
                "document": method.document,
                "document_path": pdb.document_path(method.document),
                "points": method
                    .points
                    .iter()
                    .map(|point| sequence_point_json(pdb, point))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    let sections: Vec<Value> = pdb
        .sections
        .iter()
        .map(|section| {
            json!({
                "name": section.name,
                "address": section.address,
                "size": section.size,
                "executable": section.executable,
            })
        })
        .collect();
    json!({
        "kind": match pdb.kind {
            binary::pdb::PdbKind::Portable => "portable",
            binary::pdb::PdbKind::Native => "native",
        },
        "documents": documents,
        "methods": methods,
        "sections": sections,
    })
}

fn function_json(function: &inst_analysis::Function) -> Value {
    json!({
        "id": function.id,
        "name": function.name,
        "start": function.start,
        "end": function.end,
        "instruction_count": function.instruction_count,
        "origin": function.origin.as_str(),
        "confidence": function.confidence,
        "candidate_origins": function
            .candidate_origins
            .iter()
            .map(|origin| origin.as_str())
            .collect::<Vec<_>>(),
    })
}

fn jump_table_json(table: &inst_analysis::JumpTable) -> Value {
    json!({
        "branch": table.branch,
        "table": table.table,
        "entry_size": table.entry_size,
        "relative": table.relative,
        "targets": table.targets,
    })
}

fn analysis_json(
    name: &str,
    base: u64,
    size: usize,
    instructions: &[inst_model::Instruction],
    focus: Option<u64>,
    symbol_names: &BTreeMap<u64, String>,
    dwarf: Option<&binary::dwarf::DwarfInfo>,
    hints: Option<&FunctionHints>,
    trace: Option<&crate::trace::TraceImport>,
) -> Value {
    let default_hints = FunctionHints::default();
    let coverage = trace.map(|trace| trace.coverage(instructions));
    let summary = analyze_program_with_hints(
        instructions,
        symbol_names,
        hints.unwrap_or(&default_hints),
    );
    let categories: BTreeMap<String, usize> = summary
        .categories
        .iter()
        .map(|(category, count)| (format!("{category:?}"), *count))
        .collect();
    let functions: Vec<Value> = summary
        .functions()
        .iter()
        .map(|function| {
            let source = dwarf
                .and_then(|dwarf| dwarf.line_for(function.start))
                .map(binary::dwarf::LineEntry::location);
            json!({
                "id": function.id,
                "name": function.name,
                "start": function.start,
                "end": function.end,
                "instruction_count": function.instruction_count,
                "origin": function.origin.as_str(),
                "confidence": function.confidence,
                "candidate_origins": function
                    .candidate_origins
                    .iter()
                    .map(|origin| origin.as_str())
                    .collect::<Vec<_>>(),
                "callers": summary.call_graph.callers_of(function.id),
                "callees": summary.call_graph.callees_of(function.id),
                "source": source.as_ref().map(source_location_json),
            })
        })
        .collect();
    let external_calls: Vec<Value> = summary
        .call_graph
        .external_calls
        .iter()
        .map(|edge| {
            let target_name = match edge.to {
                Some(to) if edge.kind == inst_analysis::CallKind::Metadata => {
                    metadata_name_at(instructions, edge.from, to)
                }
                Some(to) => symbol_names.get(&to).cloned(),
                None => None,
            };
            json!({
                "from": edge.from,
                "to": edge.to,
                "target_name": target_name,
                "kind": match edge.kind {
                    inst_analysis::CallKind::Direct => "direct",
                    inst_analysis::CallKind::Indirect => "indirect",
                    inst_analysis::CallKind::Metadata => "metadata",
                },
            })
        })
        .collect();
    let mut constant_sources: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut constants = Vec::new();
    for (address, resolved) in &summary.constants {
        for constant in resolved {
            *constant_sources
                .entry(constant_source_label(constant.source))
                .or_insert(0) += 1;
            constants.push(json!({
                "address": address,
                "value": constant.value,
                "source": constant_source_label(constant.source),
                "operand_index": constant.operand_index,
                "signed": constant.signed,
            }));
        }
    }
    let cfg = build_cfg(instructions);
    let blocks: Vec<Value> = cfg
        .blocks
        .iter()
        .map(|block| {
            let execution_count = coverage
                .as_ref()
                .map(|coverage| coverage.block_count_for_range(
                    addr_value(block.start),
                    addr_value(block.end),
                ).unwrap_or(0));
            let mut value = json!({
                "id": block.id,
                "start": addr_value(block.start),
                "end": addr_value(block.end),
                "instructions": block.instructions.len(),
                "successors": block.successors,
                "predecessors": block.predecessors,
                "indirect": block.has_indirect_successor,
                "execution_state": execution_state_json(block.execution_state),
                "it_state": it_state_json(block.it_state),
            });
            if let Some(count) = execution_count
                && let Some(object) = value.as_object_mut()
            {
                object.insert("execution_count".into(), json!(count));
                object.insert("executed".into(), json!(count > 0));
            }
            value
        })
        .collect();
    let edges: Vec<Value> = cfg
        .edges
        .iter()
        .map(|edge| {
            json!({
                "from": edge.from,
                "to": edge.to,
                "kind": format!("{:?}", edge.kind),
                "target_state": execution_state_json(edge.target_state),
            })
        })
        .collect();
    let xrefs = build_xrefs(instructions);
    let mut xref_kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut xref_entries = Vec::new();
    for (_, refs) in xrefs.iter() {
        for reference in refs {
            *xref_kinds
                .entry(reference_kind_label(reference.kind))
                .or_insert(0) += 1;
            xref_entries.push(json!({
                "from": reference.from,
                "to": reference.to,
                "kind": reference_kind_label(reference.kind),
                "target_name": symbol_names.get(&reference.to),
            }));
        }
    }
    let memory_references: Vec<Value> = summary
        .memory
        .references
        .iter()
        .map(|reference| {
            json!({
                "instruction": reference.instruction,
                "address": reference.address,
                "function_id": reference.function_id,
                "function": reference.function_name,
                "access": operand_access_label(reference.access),
                "region": memory_region_json(reference.region),
                "confidence": reference.confidence.label(),
                "displacement": reference.displacement,
                "indexed": reference.indexed,
            })
        })
        .collect();
    let pointer_facts: Vec<Value> = summary
        .memory
        .pointers
        .iter()
        .map(|fact| {
            json!({
                "instruction": fact.instruction,
                "address": fact.address,
                "function_id": fact.function_id,
                "register": fact.register,
                "operation": format!("{:?}", fact.operation),
                "target": pointer_target_json(fact.value.target),
                "confidence": fact.value.confidence.label(),
            })
        })
        .collect();
    let pointer_arithmetic: Vec<Value> = summary
        .memory
        .arithmetic
        .iter()
        .map(|pattern| {
            json!({
                "instruction": pattern.instruction,
                "address": pattern.address,
                "function_id": pattern.function_id,
                "register": pattern.register,
                "operation": format!("{:?}", pattern.operation),
                "input": pointer_target_json(pattern.input.target),
                "offset": pattern.offset,
                "result": pattern.result.map(|value| pointer_target_json(value.target)),
                "confidence": pattern.confidence.label(),
            })
        })
        .collect();
    let structures: Vec<Value> = summary
        .memory
        .structures
        .iter()
        .map(|structure| {
            json!({
                "function_id": structure.function_id,
                "function": structure.function_name,
                "base": pointer_target_json(structure.base),
                "confidence": structure.confidence.label(),
                "fields": structure
                    .fields
                    .iter()
                    .map(|field| {
                        json!({
                            "offset": field.offset,
                            "instruction_indices": field.instruction_indices,
                            "addresses": field.addresses,
                        })
                    })
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "name": name,
        "base": base,
        "size": size,
        "focus": focus,
        "instructions": instructions.len(),
        "categories": categories,
        "functions": functions,
        "external_calls": external_calls,
        "constants": constants,
        "constant_sources": constant_sources,
        "cfg": {
            "blocks": blocks,
            "edges": edges,
        },
        "xrefs": {
            "targets": xrefs.iter().count(),
            "by_kind": xref_kinds,
            "entries": xref_entries,
        },
        "stack": {
            "final_depth": summary.stack_state.depth,
            "unresolved": summary.stack_state.unresolved,
        },
        "memory": {
            "references": memory_references,
            "pointers": pointer_facts,
            "arithmetic": pointer_arithmetic,
            "structures": structures,
        },
        "trace": coverage.as_ref().map(trace_coverage_json),
    })
}

fn operand_access_label(access: inst_model::OperandAccess) -> &'static str {
    if access == inst_model::OperandAccess::ADDRESS_ONLY {
        "address"
    } else if access.reads() && access.writes() {
        "read_write"
    } else if access.writes() {
        "write"
    } else if access.reads() {
        "read"
    } else {
        "none"
    }
}

fn pointer_target_json(target: inst_analysis::PointerTarget) -> Value {
    match target {
        inst_analysis::PointerTarget::Stack { offset } => {
            json!({"kind": "stack", "offset": offset})
        }
        inst_analysis::PointerTarget::Global { address } => {
            json!({"kind": "global", "address": address})
        }
    }
}

fn memory_region_json(region: inst_analysis::MemoryRegion) -> Value {
    match region {
        inst_analysis::MemoryRegion::Stack { offset } => {
            json!({"kind": "stack", "offset": offset})
        }
        inst_analysis::MemoryRegion::Global { address } => {
            json!({"kind": "global", "address": address})
        }
        inst_analysis::MemoryRegion::Indexed { base, offset } => json!({
            "kind": "indexed",
            "base": pointer_target_json(base),
            "offset": offset,
        }),
        inst_analysis::MemoryRegion::Unknown => json!({"kind": "unknown"}),
    }
}

fn trace_coverage_json(coverage: &inst_analysis::TraceCoverage) -> Value {
    json!({
        "total_instructions": coverage.total_instructions,
        "executed_instructions": coverage.executed_instructions,
        "total_blocks": coverage.total_blocks,
        "executed_blocks": coverage.executed_blocks,
        "dynamic_instruction_count": coverage.dynamic_instruction_count,
        "matched_instruction_events": coverage.matched_instruction_events,
        "unmatched_instruction_events": coverage.unmatched_instruction_events,
        "matched_block_events": coverage.matched_block_events,
        "unmatched_block_events": coverage.unmatched_block_events,
        "blocks": coverage.blocks.iter().map(|block| json!({
            "id": block.block,
            "start": block.start,
            "end": block.end,
            "execution_count": block.count,
            "executed": block.count > 0,
        })).collect::<Vec<_>>(),
    })
}

fn execution_state_json(state: inst_model::ExecutionState) -> Value {
    let label = match state {
        inst_model::ExecutionState::Unknown => "Unknown",
        inst_model::ExecutionState::Arm => "Arm",
        inst_model::ExecutionState::Thumb => "Thumb",
    };
    json!(label)
}

fn it_state_json(state: Option<inst_model::ItState>) -> Value {
    match state {
        Some(it) => json!({
            "condition": format!("{:?}", it.condition),
            "mask": it.mask,
        }),
        None => Value::Null,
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
    dwarf: Option<&binary::dwarf::DwarfInfo>,
    hints: Option<&FunctionHints>,
    trace: Option<&crate::trace::TraceImport>,
) {
    println!(
        "== {name} @ {:#x} ({size} bytes, {} instructions) ==",
        base,
        instructions.len()
    );
    let default_hints = FunctionHints::default();
    let coverage = trace.map(|trace| trace.coverage(instructions));
    let summary = analyze_program_with_hints(
        instructions,
        symbol_names,
        hints.unwrap_or(&default_hints),
    );
    let categories: Vec<String> = summary
        .categories
        .iter()
        .map(|(category, count)| format!("{category:?}={count}"))
        .collect();
    println!("categories: {}", categories.join(" "));
    if let Some(coverage) = coverage.as_ref() {
        println!(
            "trace: {}/{} instructions executed, {}/{} blocks executed, {} dynamic instruction hits",
            coverage.executed_instructions,
            coverage.total_instructions,
            coverage.executed_blocks,
            coverage.total_blocks,
            coverage.dynamic_instruction_count,
        );
        if coverage.matched_instruction_events < trace.map_or(0, |t| t.summary.instruction_events) {
            println!(
                "  mapped instruction events not in this slice: {} (unmatched in slice: {})",
                trace.map_or(0, |t| t.summary.instruction_events)
                    .saturating_sub(coverage.matched_instruction_events),
                coverage.unmatched_instruction_events,
            );
        }
    }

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
        let source = dwarf
            .and_then(|dwarf| dwarf.line_for(function.start))
            .map(|line| format!(" @ {}:{}", line.file, line.line))
            .unwrap_or_default();
        println!(
            "  [{}] {} {:#x}..{:#x} ({} insns) [{} {}%] callers={:?} callees={:?}{source}",
            function.id,
            function.name,
            function.start,
            function.end,
            function.instruction_count,
            function.origin.as_str(),
            function.confidence,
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
        let trace_label = coverage
            .as_ref()
            .map(|coverage| {
                let count = coverage
                    .block_count_for_range(addr_value(block.start), addr_value(block.end))
                    .unwrap_or(0);
                if count > 0 {
                    format!(" · executed {count}x")
                } else {
                    " · not executed".to_string()
                }
            })
            .unwrap_or_default();
        println!(
            "  #{} {:#x}..{:#x} ({} insns) succ=[{}] pred=[{}]{}{trace_label}",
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
    let named: Vec<_> = xrefs
        .iter()
        .flat_map(|(_, refs)| refs.iter())
        .filter_map(|reference| {
            symbol_names
                .get(&reference.to)
                .map(|name| (reference, name))
        })
        .collect();
    for (reference, name) in named.iter().take(16) {
        println!(
            "  xref {:#x} -> {name} {:#x} ({})",
            reference.from,
            reference.to,
            reference_kind_label(reference.kind)
        );
    }
    if named.len() > 16 {
        println!("  … {} more named xrefs", named.len() - 16);
    }

    let memory_refs: Vec<_> = summary
        .memory
        .references
        .iter()
        .filter(|reference| in_focus(reference.address))
        .collect();
    let pointer_facts = summary
        .memory
        .pointers
        .iter()
        .filter(|fact| in_focus(fact.address))
        .count();
    let arithmetic = summary
        .memory
        .arithmetic
        .iter()
        .filter(|pattern| in_focus(pattern.address))
        .count();
    let structures = summary.memory.structures.len();
    println!(
        "memory: {} references, {pointer_facts} pointer facts, {arithmetic} arithmetic patterns, {structures} structures",
        memory_refs.len()
    );
    for reference in memory_refs.iter().take(16) {
        let region = match reference.region {
            inst_analysis::MemoryRegion::Stack { offset } => format!("stack[{offset:+}]"),
            inst_analysis::MemoryRegion::Global { address } => format!("global {address:#x}"),
            inst_analysis::MemoryRegion::Indexed { base, offset } => {
                let base = match base {
                    inst_analysis::PointerTarget::Stack { offset: base_offset } => {
                        format!("stack[{base_offset:+}]")
                    }
                    inst_analysis::PointerTarget::Global { address } => format!("global {address:#x}"),
                };
                format!("{base}{offset:+} indexed")
            }
            inst_analysis::MemoryRegion::Unknown => "unknown".to_string(),
        };
        println!(
            "  {:#x}: {} {region} ({}){}",
            reference.address,
            operand_access_label(reference.access),
            reference.confidence.label(),
            if reference.indexed { " indexed" } else { "" },
        );
    }
    if memory_refs.len() > 16 {
        println!("  … {} more memory references", memory_refs.len() - 16);
    }
}

impl Console {
    /// Execute one console command. Returns `false` for `quit`/`exit`.
    fn execute_line(&mut self, line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return true;
        }
        let mut force_json = false;
        let parts: Vec<String> = trimmed
            .split_whitespace()
            .filter_map(|part| {
                if part == "--json" {
                    force_json = true;
                    None
                } else {
                    Some(part.to_string())
                }
            })
            .collect();
        if parts.is_empty() {
            return true;
        }
        self.json_now = self.json || force_json;
        match parts[0].as_str() {
            "open" => {
                if parts.len() < 2 {
                    self.emit_fail("open", "Usage: open <path>");
                } else {
                    self.open(&parts[1..].join(" "));
                }
            }
            "inspect" => self.inspect(&parts[1..]),
            "hex" => self.hex(&parts[1..]),
            "disasm" => self.disasm(&parts[1..]),
            "analyze" => self.analyze(&parts[1..]),
            "discover" => self.discover(&parts[1..]),
            "function" => self.function_command(&parts[1..]),
            "isearch" | "findcode" | "searchinsn" => self.instruction_search_command(&parts[1..]),
            "deps" | "dependencies" | "dataflow" => self.dependency_command(&parts[1..]),
            "struct" | "structs" => self.structure_command(&parts[1..]),
            "project" => self.project_command(),
            "trace" | "coverage" => self.trace_command(&parts[1..]),
            "compare" | "diff" => self.compare_command(&parts[1..]),
            "pdb" => self.show_pdb(),
            "dwarf" => self.show_dwarf(&parts[1..]),
            "info" => self.show_info(),
            "slice" => self.slice_command(&parts[1..]),
            "symbols" => self.show_symbols(&parts[1..]),
            "imports" => self.show_imports(&parts[1..]),
            "v2f" => self.convert_address(&parts[1..], true),
            "f2v" => self.convert_address(&parts[1..], false),
            "addr" => self.address_info(&parts[1..]),
            "rebase" => self.set_rebase(&parts[1..]),
            "search" | "find" => self.search(&parts[1..]),
            "patch" | "write" => self.patch_bytes(&parts[1..]),
            "nop" => self.patch_nop(&parts[1..]),
            "save" => self.save_buffer(&parts[1..]),
            "syntax" => self.syntax(&parts[1..]),
            "json" => {
                let enabled = match parts.get(1).map(String::as_str) {
                    Some("on" | "true") => true,
                    Some("off" | "false") => false,
                    _ => !self.json,
                };
                self.json = enabled;
                self.json_now = enabled;
                if enabled {
                    emit_json(json!({"command": "json", "enabled": true}));
                } else {
                    println!("JSON output off");
                }
            }
            "help" => self.help(),
            "quit" | "exit" => return false,
            other => self.emit_fail("unknown", &format!("Unknown command: {other}")),
        }
        true
    }
}
pub fn main() {
    let args: Vec<String> = std::env::args().collect();
    let default_json = args.iter().any(|arg| arg == "--json");
    let arm_push_pop_aliases = !args.iter().any(|arg| {
        matches!(arg.as_str(), "--arm-stm" | "--arm-no-aliases" | "--stm-ldm")
    });
    let mut console = Console::new(
        default_json,
        DisasmOptions {
            arm_push_pop_aliases,
        },
    );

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
