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
//!   call graph, constants, CFG, xrefs, jump tables); CLR/JVM/DEX methods and WASM
//!   module bodies decode from their metadata; PDB files print documents/
//!   sequence points or native symbols
//! - `discover <arch> [max]` — recursively discover functions and jump tables
//! - `pdb` — show debug info/symbols for an open PDB file
//! - `dwarf [summary|files|functions|inlines|lines] [filter]` — show DWARF debug info
//! - `info [--json]` — format, entry point, image base, sections, symbol/import/PDB/DWARF counts
//! - `symbols [filter] [--json]` / `imports [filter] [--json]` — list demangled symbols/imports
//! - `sections [filter]` / `strings [min] [filter]` / `functions [arch] [max] [filter]` / `xrefs <target>` — inspect sections, strings and code cross-references
//! - `functions dex [filter]` / `apk <entries|dexs|classes|methods|manifest> [filter]` / `dex <classes|methods|strings> [filter]` / `extract <entry> <out>` — Android APK/DEX inspection and member extraction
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
use crate::disasm::{self, DisasmOptions, InstructionExt};
use crate::discovery;
use crate::patch;
use crate::search::{self, SearchMode};
use inst_analysis::{
    BlockId, FunctionHints, ReferenceKind, ResolvedConstant, analyze_program_with_hints, build_cfg,
    build_xrefs,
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

mod analysis_commands;
mod binary_commands;
mod editing_commands;
mod helpers;
mod integration_commands;
mod search_commands;
mod structure_commands;

use helpers::*;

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
            "  sections [filter]  list sections with address, file offset, size and NOBITS status",
            "  strings [min] [filter]  scan printable ASCII/UTF-16 strings with offsets and tags",
            "  functions [arch] [max] [filter]  list functions (Go pclntab/DEX metadata or recursive discovery) with source lines",
            "  functions dex [filter]  list methods defined in a DEX file or APK without recursive discovery",
            "  xrefs <address|text|symbol> [arch] [max]  find code references to an address, string or symbol",
            "  apk entries|dexs|classes|methods|manifest [filter]  inspect APK archive members, DEX metadata and binary manifest",
            "  dex classes|methods|strings [filter]  inspect a standalone DEX file's metadata",
            "  extract <entry> <out>  extract an APK archive member to a file",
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
            "sections" => self.show_sections(&parts[1..]),
            "strings" => self.show_strings(&parts[1..]),
            "xrefs" | "refs" => self.show_xrefs(&parts[1..]),
            "functions" | "funcs" => self.show_functions(&parts[1..]),
            "apk" => self.show_apk(&parts[1..]),
            "dex" => self.show_dex(&parts[1..]),
            "extract" => self.extract_entry(&parts[1..]),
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
    let arm_push_pop_aliases = !args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--arm-stm" | "--arm-no-aliases" | "--stm-ldm"));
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
