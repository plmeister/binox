//! Instruction and value search over decoded common-model instructions.
//!
//! Queries operate exclusively on `inst-model` facts (operands, register
//! effects and control-flow classifications), so the same query works across
//! every architecture Binox decodes. The GUI runs section decoding on the
//! background executor; sections are capped to a bounded prefix so huge files
//! never block or exhaust the UI.

use std::collections::BTreeMap;
use std::fmt;

use inst_model::analysis::{RegisterEffects, register_effects};
use inst_model::{Address, ControlFlow, Instruction, Operand, Register, RegisterClass};

use crate::binary::{BinaryInfo, Section, raw_section};
use crate::disasm::{Arch, DisasmOptions, InstructionExt};

/// Maximum prefix of each executable section decoded by one search.
pub const MAX_SEARCH_SECTION_BYTES: u64 = 8 * 1024 * 1024;
/// Default cap on decoded instructions per section (keeps UI work bounded).
pub const DEFAULT_MAX_INSTRUCTIONS: usize = 200_000;
/// Default cap on reported results.
pub const DEFAULT_MAX_RESULTS: usize = 512;

/// Which register effects a query asks about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterAccess {
    /// Register is read (plain read or read/write).
    Read,
    /// Register is written (plain write or read/write).
    Write,
    /// Register is both read and written by the same instruction.
    ReadWrite,
}

impl RegisterAccess {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::ReadWrite => "read-write",
        }
    }
}

/// Which control-flow class a target query matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKind {
    Any,
    Call,
    Branch,
}

impl TargetKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Call => "call",
            Self::Branch => "branch",
        }
    }
}

/// The primary search pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SearchPattern {
    /// Match an immediate operand equal to `value`. Optional `width` is in
    /// bits and must equal the operand's encoded immediate width.
    Immediate { value: i128, width: Option<u16> },
    /// Match consecutive instructions. Each pattern is either a mnemonic or a
    /// normalized `mnemonic operands` string; `*` matches any instruction.
    Sequence(Vec<String>),
    /// Match instructions that access a register in the requested direction.
    Register {
        register: String,
        access: RegisterAccess,
    },
    /// Match direct branches/calls resolving to the requested target address.
    Target { address: u64, kind: TargetKind },
}

impl SearchPattern {
    #[allow(dead_code)]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Immediate { .. } => "immediate",
            Self::Sequence(_) => "sequence",
            Self::Register { .. } => "register",
            Self::Target { .. } => "target",
        }
    }
}

/// A complete instruction query: one pattern plus optional register filters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstructionQuery {
    pub pattern: SearchPattern,
    /// Every listed register must be read by the matched instruction.
    pub reads: Vec<String>,
    /// Every listed register must be written by the matched instruction.
    pub writes: Vec<String>,
}

impl InstructionQuery {
    #[allow(dead_code)]
    pub fn new(pattern: SearchPattern) -> Self {
        Self {
            pattern,
            reads: Vec::new(),
            writes: Vec::new(),
        }
    }

    /// Parse an instruction query from whitespace-separated tokens.
    ///
    /// Syntax: `imm <value> [width=<bits>]`,
    /// `seq <insn> | <insn> ...`, `reg <name> [read|write|readwrite]`,
    /// `target <address> [any|call|branch]`, plus optional `reads:<reg>` /
    /// `writes:<reg>` filters anywhere.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let tokens: Vec<String> = raw
            .split_whitespace()
            .map(str::to_string)
            .collect();
        if tokens.is_empty() {
            return Err(usage());
        }
        let mut reads = Vec::new();
        let mut writes = Vec::new();
        let mut rest = Vec::new();
        for token in tokens {
            let lower = token.to_ascii_lowercase();
            if lower.starts_with("reads:") {
                push_register_list(&token["reads:".len()..], &mut reads)?;
            } else if lower.starts_with("read=") {
                push_register_list(&token["read=".len()..], &mut reads)?;
            } else if lower.starts_with("writes:") {
                push_register_list(&token["writes:".len()..], &mut writes)?;
            } else if lower.starts_with("write=") {
                push_register_list(&token["write=".len()..], &mut writes)?;
            } else {
                rest.push(token);
            }
        }
        if rest.is_empty() {
            return Err(usage());
        }
        let mode = rest[0].to_ascii_lowercase();
        let args = &rest[1..];
        let pattern = match mode.as_str() {
            "imm" | "immediate" | "value" => {
                let Some(raw_value) = args.first() else {
                    return Err("Usage: imm <value> [width=<bits>]".into());
                };
                let value = parse_i128(raw_value)?;
                let mut width = None;
                for arg in &args[1..] {
                    let lower = arg.to_ascii_lowercase();
                    if let Some(raw_width) = lower
                        .strip_prefix("width=")
                        .or_else(|| lower.strip_prefix("w="))
                    {
                        width = Some(parse_width(raw_width)?);
                    } else {
                        return Err(format!("Unknown immediate option '{arg}'"));
                    }
                }
                SearchPattern::Immediate { value, width }
            }
            "seq" | "sequence" | "insns" => {
                let joined = args.join(" ");
                let patterns: Vec<String> = joined
                    .split('|')
                    .map(|part| part.trim().to_string())
                    .filter(|part| !part.is_empty())
                    .collect();
                if patterns.is_empty() {
                    return Err("Usage: seq <instruction> | <instruction> ...".into());
                }
                SearchPattern::Sequence(patterns)
            }
            "reg" | "register" => {
                let Some(register) = args.first() else {
                    return Err("Usage: reg <register> [read|write|readwrite]".into());
                };
                let access = match args.get(1).map(|value| value.to_ascii_lowercase()) {
                    None => RegisterAccess::ReadWrite,
                    Some(value) => match value.as_str() {
                        "read" | "reads" | "r" => RegisterAccess::Read,
                        "write" | "writes" | "w" => RegisterAccess::Write,
                        "both" | "readwrite" | "rw" | "read-write" => RegisterAccess::ReadWrite,
                        other => {
                            return Err(format!(
                                "Unknown register access '{other}' (expected read, write or readwrite)"
                            ));
                        }
                    },
                };
                SearchPattern::Register {
                    register: register.clone(),
                    access,
                }
            }
            "target" | "call" | "branch" => {
                let Some(raw_address) = args.first() else {
                    return Err("Usage: target <address> [any|call|branch]".into());
                };
                let address = crate::util::parse_offset(raw_address)?;
                let kind = if mode == "call" {
                    TargetKind::Call
                } else if mode == "branch" {
                    TargetKind::Branch
                } else {
                    match args.get(1).map(|value| value.to_ascii_lowercase()) {
                        None => TargetKind::Any,
                        Some(value) => match value.as_str() {
                            "any" | "both" => TargetKind::Any,
                            "call" | "calls" => TargetKind::Call,
                            "branch" | "branches" | "jump" | "jumps" => TargetKind::Branch,
                            other => {
                                return Err(format!(
                                    "Unknown target kind '{other}' (expected any, call or branch)"
                                ));
                            }
                        },
                    }
                };
                SearchPattern::Target { address, kind }
            }
            other => {
                return Err(format!("Unknown instruction search mode '{other}'. {}", usage()));
            }
        };
        Ok(Self {
            pattern,
            reads,
            writes,
        })
    }

    pub fn description(&self) -> String {
        let mut parts = Vec::new();
        match &self.pattern {
            SearchPattern::Immediate { value, width } => {
                let text = if *value < 0 {
                    format!("{value}")
                } else {
                    format!("0x{value:x}")
                };
                match width {
                    Some(bits) => parts.push(format!("imm {text} width={bits}")),
                    None => parts.push(format!("imm {text}")),
                }
            }
            SearchPattern::Sequence(patterns) => {
                parts.push(format!("seq {}", patterns.join(" | ")));
            }
            SearchPattern::Register { register, access } => {
                parts.push(format!("reg {register} {}", access.label()));
            }
            SearchPattern::Target { address, kind } => {
                parts.push(format!("target 0x{address:x} {}", kind.label()));
            }
        }
        if !self.reads.is_empty() {
            parts.push(format!("reads:{}", self.reads.join(",")));
        }
        if !self.writes.is_empty() {
            parts.push(format!("writes:{}", self.writes.join(",")));
        }
        parts.join(" ")
    }
}

fn usage() -> String {
    "Usage: imm <value> [width=<bits>] | seq <insn> | <insn> ... | reg <register> [read|write|readwrite] | target <address> [any|call|branch]".into()
}

fn push_register_list(raw: &str, out: &mut Vec<String>) -> Result<(), String> {
    let mut any = false;
    for item in raw.split(',') {
        let item = item.trim();
        if !item.is_empty() {
            out.push(item.to_string());
            any = true;
        }
    }
    if any {
        Ok(())
    } else {
        Err("Register filter is empty".into())
    }
}

fn parse_width(raw: &str) -> Result<u16, String> {
    let value: u16 = raw
        .parse()
        .map_err(|_| format!("Invalid immediate width '{raw}' (expected 8, 16, 32 or 64 bits)"))?;
    if matches!(value, 8 | 16 | 32 | 64) {
        Ok(value)
    } else {
        Err(format!(
            "Invalid immediate width {value} (expected 8, 16, 32 or 64 bits)"
        ))
    }
}

fn parse_i128(raw: &str) -> Result<i128, String> {
    let trimmed = raw.trim();
    let (negative, rest) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let magnitude = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        u128::from_str_radix(hex, 16).map_err(|_| format!("Invalid immediate value '{raw}'"))?
    } else if let Some(bin) = rest.strip_prefix("0b").or_else(|| rest.strip_prefix("0B")) {
        u128::from_str_radix(bin, 2).map_err(|_| format!("Invalid immediate value '{raw}'"))?
    } else {
        rest.parse::<u128>()
            .map_err(|_| format!("Invalid immediate value '{raw}'"))?
    };
    if negative {
        if magnitude > (i128::MAX as u128) + 1 {
            return Err(format!("Immediate value '{raw}' is out of range"));
        }
        Ok((magnitude as i128).wrapping_neg())
    } else {
        i128::try_from(magnitude)
            .map_err(|_| format!("Immediate value '{raw}' is out of range"))
    }
}

/// Bounds controlling a search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchLimits {
    pub max_results: usize,
    pub max_instructions_per_section: usize,
}

impl Default for SearchLimits {
    fn default() -> Self {
        Self {
            max_results: DEFAULT_MAX_RESULTS,
            max_instructions_per_section: DEFAULT_MAX_INSTRUCTIONS,
        }
    }
}

/// A decoded code section snapshot that can be moved to a background task.
#[derive(Clone, Debug)]
pub struct SearchSection {
    pub index: usize,
    pub name: String,
    pub file_offset: u64,
    pub address: u64,
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

/// Build capped search sections from parsed binary metadata and a reader.
pub fn collect_sections(
    info: Option<&BinaryInfo>,
    file_len: u64,
    mut read: impl FnMut(u64, usize) -> Vec<u8>,
) -> (Vec<SearchSection>, bool) {
    let mut truncated = false;
    let sections: Vec<Section> = match info {
        Some(info) if !info.sections.is_empty() => {
            let executable: Vec<Section> = info
                .sections
                .iter()
                .filter(|section| section.executable && section.size > 0)
                .cloned()
                .collect();
            if executable.is_empty() {
                info.sections
                    .iter()
                    .filter(|section| section.size > 0)
                    .cloned()
                    .collect()
            } else {
                executable
            }
        }
        _ => vec![raw_section(file_len)],
    };
    let mut out = Vec::with_capacity(sections.len());
    for (index, section) in sections.into_iter().enumerate() {
        let cap = section.size.min(MAX_SEARCH_SECTION_BYTES);
        let section_truncated = section.size > cap;
        truncated |= section_truncated;
        let bytes = read(section.offset, cap as usize);
        let address = if section.address != 0 {
            section.address
        } else {
            section.offset
        };
        out.push(SearchSection {
            index,
            name: section.name,
            file_offset: section.offset,
            address,
            bytes,
            truncated: section_truncated,
        });
    }
    (out, truncated)
}

/// One instruction search hit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstructionHit {
    pub section_index: usize,
    pub section_name: String,
    pub section_offset: u64,
    pub address: u64,
    pub size: u8,
    pub text: String,
    pub detail: String,
}

impl InstructionHit {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "section": self.section_name,
            "section_offset": self.section_offset,
            "address": self.address,
            "size": self.size,
            "text": self.text,
            "detail": self.detail,
        })
    }
}

/// Aggregated search result.
#[derive(Clone, Debug, Default)]
pub struct SearchReport {
    pub arch: String,
    pub query: String,
    pub hits: Vec<InstructionHit>,
    pub instructions_scanned: usize,
    pub sections_scanned: usize,
    pub truncated: bool,
    pub errors: Vec<String>,
}

impl SearchReport {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "command": "isearch",
            "ok": true,
            "arch": self.arch,
            "query": self.query,
            "count": self.hits.len(),
            "truncated": self.truncated,
            "instructions_scanned": self.instructions_scanned,
            "sections_scanned": self.sections_scanned,
            "errors": self.errors,
            "results": self.hits.iter().map(InstructionHit::to_json).collect::<Vec<_>>(),
        })
    }
}

/// Search multiple sections for a query. Never panics on malformed bytes;
/// decoder errors are accumulated in the report while other sections proceed.
pub fn search_sections(
    arch: Arch,
    sections: &[SearchSection],
    query: &InstructionQuery,
    options: DisasmOptions,
    limits: SearchLimits,
) -> SearchReport {
    let mut report = SearchReport {
        arch: arch.label().to_string(),
        query: query.description(),
        truncated: false,
        ..SearchReport::default()
    };
    let max_results = limits.max_results.max(1);
    for section in sections {
        if report.hits.len() >= max_results {
            report.truncated = true;
            break;
        }
        if section.truncated {
            report.truncated = true;
        }
        report.sections_scanned += 1;
        let remaining = max_results - report.hits.len();
        let instructions = match crate::disasm::disassemble_with_options(
            arch,
            &section.bytes,
            section.address,
            limits.max_instructions_per_section,
            options,
        ) {
            Ok(instructions) => instructions,
            Err(err) => {
                report
                    .errors
                    .push(format!("{}: {err}", section.name));
                continue;
            }
        };
        report.instructions_scanned += instructions.len();
        let families = register_families(&instructions);
        let mut hits = search_decoded(section, &instructions, query, &families, remaining);
        report.hits.append(&mut hits);
        if report.hits.len() >= max_results {
            report.truncated = true;
            break;
        }
    }
    report
}

/// Search a single decoded byte slice (unit-test / console helper).
#[cfg(test)]
pub fn search_bytes(
    arch: Arch,
    bytes: &[u8],
    address: u64,
    query: &InstructionQuery,
    limits: SearchLimits,
) -> SearchReport {
    let options = DisasmOptions::default();
    let section = SearchSection {
        index: 0,
        name: "(bytes)".into(),
        file_offset: address,
        address,
        bytes: bytes.to_vec(),
        truncated: false,
    };
    search_sections(arch, &[section], query, options, limits)
}

type RegisterFamily = (inst_model::InstructionSet, RegisterClass, u16);

fn register_family(reg: &Register) -> RegisterFamily {
    (reg.arch, reg.class, reg.alias_of.unwrap_or(reg.index))
}

fn register_families(instructions: &[Instruction]) -> BTreeMap<String, RegisterFamily> {
    let mut families = BTreeMap::new();
    for insn in instructions {
        let effects = register_effects(insn);
        for reg in effects
            .reads
            .iter()
            .chain(effects.writes.iter())
            .chain(effects.read_writes.iter())
        {
            if let Some(name) = &reg.name {
                families
                    .entry(name.to_ascii_lowercase())
                    .or_insert_with(|| register_family(reg));
            }
        }
    }
    families
}

fn register_matches(
    name: &str,
    regs: &[Register],
    families: &BTreeMap<String, RegisterFamily>,
) -> bool {
    let query = name.to_ascii_lowercase();
    let query_family = families.get(&query).copied();
    regs.iter().any(|reg| {
        let Some(reg_name) = reg.name.as_deref() else {
            return false;
        };
        if reg_name.eq_ignore_ascii_case(name) {
            return true;
        }
        query_family.is_some_and(|family| {
            families.get(&reg_name.to_ascii_lowercase()).copied() == Some(family)
        })
    })
}

fn effects_match_filters(
    effects: &RegisterEffects,
    query: &InstructionQuery,
    families: &BTreeMap<String, RegisterFamily>,
) -> bool {
    let mut reads: Vec<Register> = effects.reads.clone();
    reads.extend(effects.read_writes.iter().cloned());
    let mut writes: Vec<Register> = effects.writes.clone();
    writes.extend(effects.read_writes.iter().cloned());
    for requested in &query.reads {
        if !register_matches(requested, &reads, families) {
            return false;
        }
    }
    for requested in &query.writes {
        if !register_matches(requested, &writes, families) {
            return false;
        }
    }
    true
}

fn immediate_matches(imm: &inst_model::Immediate, value: i128, width: Option<u16>) -> bool {
    if let Some(width) = width
        && imm.width != width
    {
        return false;
    }
    if imm.value == value {
        return true;
    }
    let bits = imm.width.clamp(1, 128);
    let mask: u128 = if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    };
    ((imm.value as u128) & mask) == ((value as u128) & mask)
}

fn target_matches(insn: &Instruction, address: u64, kind: TargetKind) -> Option<&'static str> {
    let (target, label) = match &insn.control_flow {
        ControlFlow::Call { target } => (*target, "call"),
        ControlFlow::Branch { target, .. } => (*target, "branch"),
        ControlFlow::IndirectBranch { target } => (*target, "indirect branch"),
        _ => return None,
    };
    match kind {
        TargetKind::Call if label != "call" => return None,
        TargetKind::Branch if label == "call" => return None,
        _ => {}
    }
    let resolved = insn.resolved_target(target)?;
    let numeric = match resolved {
        Address::Virtual(value) | Address::FileOffset(value) => value,
        Address::MethodOffset(value) => value as u64,
    };
    (numeric == address).then_some(label)
}

fn normalize_asm(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let collapsed = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    let compact = collapsed
        .replace(", ", ",")
        .replace(" ,", ",")
        .replace("[ ", "[")
        .replace(" ]", "]");
    canonicalize_numbers(&compact)
}

/// Canonicalize integer literals (including masm-style `0x1234h`) so users can
/// paste the disassembly text or write plain decimal without caring about the
/// formatter's radix/suffix choice.
fn canonicalize_numbers(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        if text[i..].starts_with("0x") {
            i += 2;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'h' {
                i += 1;
            }
        } else if bytes[i].is_ascii_digit() {
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'h' && i > start {
                i += 1;
            } else {
                // Plain decimal: only consume decimal digits.
                i = start;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        let token = &text[start..i];
        let without_suffix = token.strip_suffix('h').unwrap_or(token);
        let hex = without_suffix
            .strip_prefix("0x")
            .unwrap_or(without_suffix);
        if let Ok(value) = i128::from_str_radix(hex, 16) {
            out.push_str(&value.to_string());
        } else {
            out.push_str(token);
        }
    }
    out
}

fn instruction_text(insn: &Instruction) -> String {
    insn.text()
}

fn instruction_matches_pattern(
    insn: &Instruction,
    pattern: &str,
    families: &BTreeMap<String, RegisterFamily>,
) -> bool {
    let pattern = normalize_asm(pattern.trim());
    if pattern.is_empty() {
        return true;
    }
    let text = normalize_asm(&instruction_text(insn));
    if pattern == "*" || pattern == "..." || text == pattern {
        return true;
    }
    if !pattern.contains(' ') && !pattern.contains('\t') {
        let mnemonic = normalize_asm(insn.mnemonic.as_str());
        if mnemonic == pattern {
            return true;
        }
    }
    // Allow wildcard suffix/prefix within an instruction (e.g. `mov eax,*`).
    if let Some(prefix) = pattern.strip_suffix('*') {
        return text.starts_with(prefix.trim_end());
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return text.ends_with(suffix.trim_start());
    }
    let _ = families;
    false
}

fn hit_for(
    section: &SearchSection,
    insn: &Instruction,
    detail: String,
) -> InstructionHit {
    InstructionHit {
        section_index: section.index,
        section_name: section.name.clone(),
        section_offset: section.file_offset,
        address: insn.address_u64(),
        size: insn.size,
        text: instruction_text(insn),
        detail,
    }
}

fn search_decoded(
    section: &SearchSection,
    instructions: &[Instruction],
    query: &InstructionQuery,
    families: &BTreeMap<String, RegisterFamily>,
    limit: usize,
) -> Vec<InstructionHit> {
    let mut hits = Vec::new();
    if instructions.is_empty() || limit == 0 {
        return hits;
    }
    match &query.pattern {
        SearchPattern::Sequence(patterns) => {
            let window = patterns.len();
            if window == 0 || window > instructions.len() {
                return hits;
            }
            for start in 0..=instructions.len() - window {
                let mut matched = true;
                for (offset, pattern) in patterns.iter().enumerate() {
                    let insn = &instructions[start + offset];
                    if !instruction_matches_pattern(insn, pattern, families) {
                        matched = false;
                        break;
                    }
                }
                if !matched {
                    continue;
                }
                let effects = register_effects(&instructions[start]);
                if !effects_match_filters(&effects, query, families) {
                    continue;
                }
                let texts: Vec<String> = instructions[start..start + window]
                    .iter()
                    .map(instruction_text)
                    .collect();
                let detail = texts.join(" ; ");
                hits.push(hit_for(section, &instructions[start], detail));
                if hits.len() >= limit {
                    break;
                }
            }
        }
        _ => {
            for insn in instructions {
                let effects = register_effects(insn);
                if !effects_match_filters(&effects, query, families) {
                    continue;
                }
                let detail = match &query.pattern {
                    SearchPattern::Immediate { value, width } => {
                        let matched = insn.operands.iter().any(|entry| {
                            matches!(
                                &entry.operand,
                                Operand::Immediate(imm)
                                    if immediate_matches(imm, *value, *width)
                            )
                        });
                        if !matched {
                            continue;
                        }
                        let text = if *value < 0 {
                            format!("{value}")
                        } else {
                            format!("0x{value:x}")
                        };
                        format!("immediate {text}")
                    }
                    SearchPattern::Register { register, access } => {
                        let matched = match access {
                            RegisterAccess::Read => {
                                let mut regs = effects.reads.clone();
                                regs.extend(effects.read_writes.iter().cloned());
                                register_matches(register, &regs, families)
                            }
                            RegisterAccess::Write => {
                                let mut regs = effects.writes.clone();
                                regs.extend(effects.read_writes.iter().cloned());
                                register_matches(register, &regs, families)
                            }
                            RegisterAccess::ReadWrite => {
                                register_matches(register, &effects.read_writes, families)
                            }
                        };
                        if !matched {
                            continue;
                        }
                        format!("{} {register}", access.label())
                    }
                    SearchPattern::Target { address, kind } => {
                        let Some(label) = target_matches(insn, *address, *kind) else {
                            continue;
                        };
                        format!("{label} target 0x{address:x}")
                    }
                    SearchPattern::Sequence(_) => unreachable!(),
                };
                hits.push(hit_for(section, insn, detail));
                if hits.len() >= limit {
                    break;
                }
            }
        }
    }
    hits
}

impl fmt::Display for InstructionQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.description())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(raw: &str) -> InstructionQuery {
        InstructionQuery::parse(raw).unwrap_or_else(|err| panic!("{raw}: {err}"))
    }

    fn limits() -> SearchLimits {
        SearchLimits {
            max_results: 64,
            max_instructions_per_section: 10_000,
        }
    }

    #[test]
    fn parses_queries_and_filters() {
        assert_eq!(
            query("imm 0x1234 width=32"),
            InstructionQuery {
                pattern: SearchPattern::Immediate {
                    value: 0x1234,
                    width: Some(32)
                },
                reads: vec![],
                writes: vec![],
            }
        );
        let seq = query("seq mov eax, 1 | add eax, 2 | ret");
        assert_eq!(
            seq.pattern,
            SearchPattern::Sequence(vec![
                "mov eax, 1".into(),
                "add eax, 2".into(),
                "ret".into()
            ])
        );
        let filtered = query("reg rax write reads:rbx writes:rcx,rdx");
        assert_eq!(filtered.reads, vec!["rbx"]);
        assert_eq!(filtered.writes, vec!["rcx", "rdx"]);
        assert_eq!(
            filtered.pattern,
            SearchPattern::Register {
                register: "rax".into(),
                access: RegisterAccess::Write,
            }
        );
        assert_eq!(
            query("target 0x401000 call").pattern,
            SearchPattern::Target {
                address: 0x401000,
                kind: TargetKind::Call
            }
        );
        assert!(InstructionQuery::parse("imm").is_err());
        assert!(InstructionQuery::parse("unknown 1").is_err());
        assert!(InstructionQuery::parse("imm 1 width=7").is_err());
    }

    #[test]
    fn finds_immediates_across_architectures() {
        // x86-64: mov eax, 0x12345678 ; ret
        let x86 = search_bytes(
            Arch::X86_64,
            &[0xB8, 0x78, 0x56, 0x34, 0x12, 0xC3],
            0x1000,
            &query("imm 0x12345678"),
            limits(),
        );
        assert_eq!(x86.hits.len(), 1, "{x86:#?}");
        assert_eq!(x86.hits[0].address, 0x1000);
        assert_eq!(x86.hits[0].size, 5);

        // ARM A32: mov r0, #1 ; add r1, r2, #5
        let arm = search_bytes(
            Arch::Arm,
            &[0x01, 0x00, 0xA0, 0xE3, 0x05, 0x10, 0x82, 0xE2],
            0x2000,
            &query("imm 1"),
            limits(),
        );
        assert_eq!(arm.hits.len(), 1, "{arm:#?}");
        assert_eq!(arm.hits[0].address, 0x2000);
        assert_eq!(arm.hits[0].size, 4);

        // Thumb: movs r0, #1
        let thumb = search_bytes(
            Arch::Thumb,
            &[0x01, 0x20],
            0x3000,
            &query("imm 1"),
            limits(),
        );
        assert_eq!(thumb.hits.len(), 1, "{thumb:#?}");

        // AArch64: movz x0, #0x1234
        let arm64 = search_bytes(
            Arch::Arm64,
            &[0x80, 0x46, 0x82, 0xD2],
            0x4000,
            &query("imm 0x1234"),
            limits(),
        );
        assert_eq!(arm64.hits.len(), 1, "{arm64:#?}");
        assert_eq!(arm64.hits[0].address, 0x4000);

        // RISC-V: li a0, 1 ; ret
        let riscv = search_bytes(
            Arch::RiscV64,
            &[0x13, 0x05, 0x10, 0x00, 0x82, 0x80],
            0x5000,
            &query("imm 1"),
            limits(),
        );
        assert_eq!(riscv.hits.len(), 1, "{riscv:#?}");

        // WASM: i32.const 42 ; end
        let wasm = search_bytes(
            Arch::Wasm,
            &[0x41, 0x2A, 0x0B],
            0x100,
            &query("imm 42"),
            limits(),
        );
        assert_eq!(wasm.hits.len(), 1, "{wasm:#?}");

        // JVM: bipush 42 ; return
        let jvm = search_bytes(
            Arch::Jvm,
            &[0x10, 0x2A, 0xB1],
            0x200,
            &query("imm 42"),
            limits(),
        );
        assert_eq!(jvm.hits.len(), 1, "{jvm:#?}");

        // CLR: ldc.i4.s 42 ; ret
        let clr = search_bytes(
            Arch::Clr,
            &[0x1F, 0x2A, 0x2A],
            0x300,
            &query("imm 42"),
            limits(),
        );
        assert_eq!(clr.hits.len(), 1, "{clr:#?}");

        // DEX: const/16 v0, 42
        let dex = search_bytes(
            Arch::Dex,
            &[0x13, 0x00, 0x2A, 0x00],
            0x400,
            &query("imm 42"),
            limits(),
        );
        assert_eq!(dex.hits.len(), 1, "{dex:#?}");
    }

    #[test]
    fn matches_sequences_across_variable_instruction_lengths() {
        // x86-64: mov eax, 1 (5 bytes) ; add eax, 2 (3 bytes) ; ret (1 byte)
        let bytes = [0xB8, 0x01, 0x00, 0x00, 0x00, 0x83, 0xC0, 0x02, 0xC3];
        let report = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("seq mov eax, 1 | add eax, 2 | ret"),
            limits(),
        );
        assert_eq!(report.hits.len(), 1, "{report:#?}");
        assert_eq!(report.hits[0].address, 0x1000);
        assert_eq!(report.hits[0].size, 5);
        assert!(report.hits[0].detail.contains("add eax, 2"));
        assert!(report.hits[0].detail.contains("ret"));

        // Mismatch on second instruction fails the whole sequence.
        let none = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("seq mov eax, 1 | add eax, 9 | ret"),
            limits(),
        );
        assert!(none.hits.is_empty());

        // Wildcards match any instruction at that position.
        let wild = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("seq mov eax, * | * | ret"),
            limits(),
        );
        assert_eq!(wild.hits.len(), 1, "{wild:#?}");
    }

    #[test]
    fn filters_register_reads_and_writes() {
        // mov rax, 1 ; add rbx, rax ; ret
        let bytes = [
            0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, 0x48, 0x01, 0xC3, 0xC3,
        ];
        let writes = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("reg rax write"),
            limits(),
        );
        assert_eq!(writes.hits.len(), 1, "{writes:#?}");
        assert_eq!(writes.hits[0].address, 0x1000);

        let reads = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("reg rax read"),
            limits(),
        );
        assert_eq!(reads.hits.len(), 1, "{reads:#?}");
        // Reads rax and writes rbx: add is a read-write on rbx.
        assert_eq!(reads.hits[0].address, 0x1007);

        let read_write = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("reg rbx readwrite"),
            limits(),
        );
        assert_eq!(read_write.hits.len(), 1, "{read_write:#?}");
        assert_eq!(read_write.hits[0].address, 0x1007);

        // Combined filter on an immediate query.
        let filtered = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("imm 1 writes:rax"),
            limits(),
        );
        assert_eq!(filtered.hits.len(), 1, "{filtered:#?}");

        let wrong = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("imm 1 writes:rbx"),
            limits(),
        );
        assert!(wrong.hits.is_empty());
    }

    #[test]
    fn searches_branch_and_call_targets() {
        // 0x1000: call +0 (target 0x1005) ; 0x1005: jmp +0 (target 0x1007) ; nop
        let bytes = [0xE8, 0x00, 0x00, 0x00, 0x00, 0xEB, 0x00, 0x90];
        let calls = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("target 0x1005 call"),
            limits(),
        );
        assert_eq!(calls.hits.len(), 1, "{calls:#?}");
        assert_eq!(calls.hits[0].address, 0x1000);
        assert!(calls.hits[0].detail.contains("call"));

        let branches = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("target 0x1007 branch"),
            limits(),
        );
        assert_eq!(branches.hits.len(), 1, "{branches:#?}");
        assert_eq!(branches.hits[0].address, 0x1005);

        let any = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("target 0x1005 any"),
            limits(),
        );
        assert_eq!(any.hits.len(), 1);
        // Call target is not returned when only branches are requested.
        let no_branch = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("target 0x1005 branch"),
            limits(),
        );
        assert!(no_branch.hits.is_empty());

        // RISC-V jal ra,+8 -> call target 0x1008 at 0x1000.
        let riscv = search_bytes(
            Arch::RiscV64,
            &[0xEF, 0x00, 0x80, 0x00],
            0x1000,
            &query("target 0x1008 call"),
            limits(),
        );
        assert_eq!(riscv.hits.len(), 1, "{riscv:#?}");
    }

    #[test]
    fn result_limit_and_bad_bytes_are_safe() {
        let bytes = [0x90u8; 64];
        let report = search_bytes(
            Arch::X86_64,
            &bytes,
            0x1000,
            &query("seq nop"),
            SearchLimits {
                max_results: 5,
                max_instructions_per_section: 100,
            },
        );
        assert_eq!(report.hits.len(), 5);
        assert!(report.truncated);
        assert_eq!(report.instructions_scanned, 64);

        // Malformed/truncated native encodings must not panic.
        let truncated = [0xE8, 0x01, 0x02];
        let report = search_bytes(
            Arch::X86_64,
            &truncated,
            0x1000,
            &query("imm 1"),
            limits(),
        );
        assert!(report.errors.len() <= 1);
    }

    #[test]
    fn long_files_are_bounded_by_instruction_limit() {
        // 1 MiB of NOPs: search stops at the configured instruction limit.
        let bytes = vec![0x90u8; 1024 * 1024];
        let report = search_bytes(
            Arch::X86_64,
            &bytes,
            0x10000,
            &query("seq nop"),
            SearchLimits {
                max_results: 1,
                max_instructions_per_section: 1024,
            },
        );
        assert_eq!(report.hits.len(), 1);
        assert!(report.instructions_scanned <= 1024);
        assert!(report.truncated);
    }
}
