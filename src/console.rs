//! Console REPL for Binox: a text-mode interface over the same model as
//! the GUI (DocumentBuffer + decode table + disassembler).
//!
//! Commands (each line is one command):
//! - `open <path>` — open a file (repeatable; last one becomes active)
//! - `inspect [offset] [count]` — print the data-format table for bytes at
//!   the cursor (default: offset 0, count 8)
//! - `hex [offset] [count]` — print a hex dump from offset
//! - `disasm <arch> [offset] [count]` — disassemble using inst-decoders
//! - `analyze <arch> [max]` — decode executable sections and run inst-analysis
//!   (classification, functions, call graph, constants, CFG, xrefs)
//! - `quit` / `help`

use std::io::{self, BufRead, Write};

use std::collections::BTreeMap;

use crate::binary;
use crate::buffer::DocumentBuffer;
use crate::decode::decode_table;
use crate::disasm::{self, InstructionExt};
use inst_analysis::{
    BlockId, ReferenceKind, ResolvedConstant, analyze_program, build_cfg, build_xrefs,
};

struct Console {
    buffer: Option<DocumentBuffer>,
}

impl Console {
    fn new() -> Self {
        Self { buffer: None }
    }

    fn open(&mut self, raw: &str) {
        match crate::util::resolve_path(raw) {
            Ok(path) => match DocumentBuffer::open(&path) {
                Ok(buffer) => {
                    self.buffer = Some(buffer);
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
        let sections = match parsed {
            Ok(Some(info)) => {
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
            Ok(None) => vec![binary::raw_section(len)],
            Err(err) => {
                println!("Could not parse binary: {err}");
                return;
            }
        };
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
            print_analysis(&section.name, section.address, size, &instructions, focus);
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
        println!("  quit");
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

fn print_analysis(
    name: &str,
    base: u64,
    size: usize,
    instructions: &[inst_model::Instruction],
    focus: Option<u64>,
) {
    println!(
        "== {name} @ {:#x} ({size} bytes, {} instructions) ==",
        base,
        instructions.len()
    );
    let summary = analyze_program(instructions);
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
                Some(to) => println!("  from {:#x} -> {to:#x} ({:?})", edge.from, edge.kind),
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

pub fn main() {
    let mut console = Console::new();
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
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<String> = trimmed.split_whitespace().map(|s| s.to_string()).collect();
        match parts[0].as_str() {
            "open" => {
                if parts.len() < 2 {
                    println!("Usage: open <path>");
                } else {
                    console.open(&parts[1..].join(" "));
                }
            }
            "inspect" => console.inspect(&parts[1..]),
            "hex" => console.hex(&parts[1..]),
            "disasm" => console.disasm(&parts[1..]),
            "analyze" => console.analyze(&parts[1..]),
            "quit" | "exit" => break,
            "help" => console.help(),
            other => println!("Unknown command: {other}"),
        }
    }
}
