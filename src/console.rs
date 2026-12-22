//! Console REPL for Binox: a text-mode interface over the same model as
//! the GUI (DocumentBuffer + decode table + disassembler).
//!
//! Commands (each line is one command):
//! - `open <path>` — open a file (repeatable; last one becomes active)
//! - `inspect [offset] [count]` — print the data-format table for bytes at
//!   the cursor (default: offset 0, count 8)
//! - `hex [offset] [count]` — print a hex dump from offset
//! - `disasm <arch> [offset] [count]` — disassemble using inst-decoders
//! - `quit` / `help`

use std::io::{self, BufRead, Write};

use crate::buffer::DocumentBuffer;
use crate::decode::decode_table;
use crate::disasm::{self, InstructionExt};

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
                println!("Available: {}", disasm::Arch::ALL.iter().map(|a| a.label()).collect::<Vec<_>>().join(", "));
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

    fn help(&self) {
        println!("Commands:");
        println!("  open <path>      open a file");
        println!("  inspect [off] [n]  print the data-format table for bytes at off (default 0, 8)");
        println!("  hex [off] [n]   print a hex dump from off (default 0, 16)");
        println!("  disasm <arch> [off] [n]  disassemble (archs: x86-16, x86-32, x86-64, arm, thumb, arm64, rv32, rv64, clr, jvm)");
        println!("  quit");
    }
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
            "quit" | "exit" => break,
            "help" => console.help(),
            other => println!("Unknown command: {other}"),
        }
    }
}
