//! Dynamic execution-trace import and runtime-to-file address mapping (BIN-017).
//!
//! # Trace format
//!
//! Traces are JSON objects:
//!
//! ```json
//! {
//!   "version": 1,
//!   "modules": [
//!     { "name": "app", "base": "0x7ff6a0000000", "size": "0x5000" }
//!   ],
//!   "instructions": [
//!     { "address": "0x7ff6a0001234", "count": 12 },
//!     { "module": "app", "offset": "0x1234", "count": 3 }
//!   ],
//!   "blocks": [
//!     { "start": "0x7ff6a0001234", "end": "0x7ff6a0001240", "count": 4 },
//!     { "module": "app", "start_offset": "0x1234", "end_offset": "0x1240", "count": 4 }
//!   ]
//! }
//! ```
//!
//! Numeric values may be JSON integers or strings with decimal/`0x` hex. A
//! module `base` is the runtime address corresponding to image-relative
//! address 0 (the PE runtime image base, or the load bias for PIE ELF). Module
//! `offset` values are image-relative (the same addressing as binary section
//! addresses). Without modules, absolute events are interpreted directly as
//! binary addresses; PE preferred virtual addresses are accepted too.
//!
//! Events are matched to the file through section metadata, so relocated
//! modules map to the correct stored address and file offset. Missing or
//! mismatched module/address events are counted in the import summary rather
//! than rejecting the whole trace.

use serde_json::Value;

use crate::binary::Section;
use inst_analysis::{TraceCoverage, TraceData, build_trace_coverage};

pub const TRACE_FORMAT_VERSION: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceModule {
    pub name: String,
    /// Runtime address of image-relative address 0.
    pub base: u64,
    /// Optional loaded image size used to disambiguate runtime ranges.
    pub size: Option<u64>,
}

#[derive(Clone, Debug)]
enum RawLocation {
    Absolute(u64),
    ModuleOffset {
        module: Option<String>,
        offset: u64,
    },
}

impl RawLocation {
    fn display(&self) -> u64 {
        match self {
            RawLocation::Absolute(address) => *address,
            RawLocation::ModuleOffset { offset, .. } => *offset,
        }
    }
}

#[derive(Clone, Debug)]
enum RawBlockRange {
    Absolute { start: u64, end: u64 },
    ModuleOffset {
        module: Option<String>,
        start: u64,
        end: u64,
    },
}

impl RawBlockRange {
    fn start_address(&self) -> u64 {
        match self {
            RawBlockRange::Absolute { start, .. }
            | RawBlockRange::ModuleOffset { start, .. } => *start,
        }
    }
}

/// Parsed, not-yet-mapped trace records.
#[derive(Clone, Debug, Default)]
pub struct ParsedTrace {
    pub modules: Vec<TraceModule>,
    instructions: Vec<(RawLocation, u64)>,
    blocks: Vec<(RawBlockRange, u64)>,
}

impl ParsedTrace {
    pub fn parse(json: &str) -> Result<Self, String> {
        let root: Value = serde_json::from_str(json)
            .map_err(|err| format!("Invalid trace JSON: {err}"))?;
        let object = root
            .as_object()
            .ok_or_else(|| "Trace must be a JSON object".to_string())?;

        if let Some(version) = object.get("version") {
            let version = parse_u64(version, "version")?;
            if version != TRACE_FORMAT_VERSION {
                return Err(format!(
                    "Unsupported trace version {version}; expected {TRACE_FORMAT_VERSION}"
                ));
            }
        }

        let mut modules = Vec::new();
        if let Some(value) = object.get("modules") {
            let array = value
                .as_array()
                .ok_or_else(|| "\"modules\" must be an array".to_string())?;
            for (index, item) in array.iter().enumerate() {
                let module = parse_module(item, index)?;
                if modules
                    .iter()
                    .any(|existing: &TraceModule| existing.name == module.name)
                {
                    return Err(format!("Duplicate trace module name \"{}\"", module.name));
                }
                modules.push(module);
            }
        } else if let Some(base) = object.get("base") {
            let name = match object.get("module") {
                Some(Value::String(name)) if !name.trim().is_empty() => name.trim().to_string(),
                Some(_) => return Err("\"module\" must be a non-empty string".to_string()),
                None => "main".to_string(),
            };
            let size = match object.get("size") {
                Some(value) => Some(parse_u64(value, "size")?),
                None => None,
            };
            modules.push(TraceModule {
                name,
                base: parse_u64(base, "base")?,
                size,
            });
        }

        let mut instructions = Vec::new();
        if let Some(value) = object.get("instructions") {
            let array = value
                .as_array()
                .ok_or_else(|| "\"instructions\" must be an array".to_string())?;
            for (index, item) in array.iter().enumerate() {
                instructions.push(parse_instruction(item, index)?);
            }
        }
        let mut blocks = Vec::new();
        if let Some(value) = object.get("blocks") {
            let array = value
                .as_array()
                .ok_or_else(|| "\"blocks\" must be an array".to_string())?;
            for (index, item) in array.iter().enumerate() {
                blocks.push(parse_block(item, index)?);
            }
        }
        if instructions.is_empty() && blocks.is_empty() {
            return Err(
                "Trace contains no instruction or block counts (expected \"instructions\" and/or \"blocks\" entries)"
                    .to_string(),
            );
        }
        Ok(Self {
            modules,
            instructions,
            blocks,
        })
    }
}

fn parse_module(value: &Value, index: usize) -> Result<TraceModule, String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("modules[{index}] must be an object"))?;
    let name = match object.get("name") {
        Some(Value::String(name)) if !name.trim().is_empty() => name.trim().to_string(),
        Some(_) => return Err(format!("modules[{index}].name must be a non-empty string")),
        None => format!("module{index}"),
    };
    let base_value = object
        .get("base")
        .ok_or_else(|| format!("modules[{index}] is missing \"base\""))?;
    let base = parse_u64(base_value, &format!("modules[{index}].base"))?;
    let size = match object.get("size") {
        Some(value) => Some(parse_u64(value, &format!("modules[{index}].size"))?),
        None => None,
    };
    if size == Some(0) {
        return Err(format!("modules[{index}].size must be greater than zero"));
    }
    Ok(TraceModule { name, base, size })
}

fn parse_instruction(value: &Value, index: usize) -> Result<(RawLocation, u64), String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("instructions[{index}] must be an object"))?;
    let count = match object.get("count") {
        Some(value) => parse_u64(value, &format!("instructions[{index}].count"))?,
        None => 1,
    };
    let module = match object.get("module") {
        Some(Value::String(name)) if !name.trim().is_empty() => Some(name.trim().to_string()),
        Some(_) => {
            return Err(format!(
                "instructions[{index}].module must be a non-empty string"
            ));
        }
        None => None,
    };
    let location = if let Some(offset) = object.get("offset") {
        if object.contains_key("address") {
            return Err(format!(
                "instructions[{index}] must use either \"address\" or \"module\"+\"offset\", not both"
            ));
        }
        let offset = parse_u64(offset, &format!("instructions[{index}].offset"))?;
        RawLocation::ModuleOffset { module, offset }
    } else if let Some(address) = object.get("address") {
        if module.is_some() {
            return Err(format!(
                "instructions[{index}] cannot combine \"module\" with \"address\"; use \"offset\" for module-relative addresses"
            ));
        }
        RawLocation::Absolute(parse_u64(
            address,
            &format!("instructions[{index}].address"),
        )?)
    } else {
        return Err(format!(
            "instructions[{index}] needs \"address\" or \"module\"+\"offset\""
        ));
    };
    Ok((location, count))
}

fn parse_block(value: &Value, index: usize) -> Result<(RawBlockRange, u64), String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("blocks[{index}] must be an object"))?;
    let count = match object.get("count") {
        Some(value) => parse_u64(value, &format!("blocks[{index}].count"))?,
        None => 1,
    };
    let module = match object.get("module") {
        Some(Value::String(name)) if !name.trim().is_empty() => Some(name.trim().to_string()),
        Some(_) => return Err(format!("blocks[{index}].module must be a non-empty string")),
        None => None,
    };
    let has_offset_range =
        object.contains_key("start_offset") || object.contains_key("end_offset");
    let range = if has_offset_range {
        if object.contains_key("start") || object.contains_key("end") {
            return Err(format!(
                "blocks[{index}] must use either start/end or module-relative start_offset/end_offset, not both"
            ));
        }
        let start = object
            .get("start_offset")
            .ok_or_else(|| format!("blocks[{index}] is missing \"start_offset\""))?;
        let end = object
            .get("end_offset")
            .ok_or_else(|| format!("blocks[{index}] is missing \"end_offset\""))?;
        let start = parse_u64(start, &format!("blocks[{index}].start_offset"))?;
        let end = parse_u64(end, &format!("blocks[{index}].end_offset"))?;
        if end <= start {
            return Err(format!(
                "blocks[{index}] end_offset must be greater than start_offset"
            ));
        }
        RawBlockRange::ModuleOffset {
            module,
            start,
            end,
        }
    } else {
        let start = object
            .get("start")
            .ok_or_else(|| format!("blocks[{index}] is missing \"start\""))?;
        let end = object
            .get("end")
            .ok_or_else(|| format!("blocks[{index}] is missing \"end\""))?;
        if module.is_some() {
            return Err(format!(
                "blocks[{index}] cannot combine \"module\" with absolute start/end; use start_offset/end_offset"
            ));
        }
        let start = parse_u64(start, &format!("blocks[{index}].start"))?;
        let end = parse_u64(end, &format!("blocks[{index}].end"))?;
        if end <= start {
            return Err(format!("blocks[{index}] end must be greater than start"));
        }
        RawBlockRange::Absolute { start, end }
    };
    Ok((range, count))
}

fn parse_u64(value: &Value, field: &str) -> Result<u64, String> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| format!("{field} must be a non-negative integer")),
        Value::String(raw) => {
            let raw = raw.trim();
            if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16)
                    .map_err(|_| format!("{field} is not a valid hex integer: {raw:?}"))
            } else {
                raw.parse::<u64>()
                    .map_err(|_| format!("{field} is not a valid integer: {raw:?}"))
            }
        }
        _ => Err(format!("{field} must be an integer or numeric string")),
    }
}

/// Diagnostics collected while mapping a trace into a binary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceImportSummary {
    pub instruction_events: usize,
    pub block_events: usize,
    pub mapped_instruction_events: usize,
    pub mapped_block_events: usize,
    pub unmapped_events: usize,
    pub unknown_module_events: usize,
    pub ambiguous_events: usize,
    /// Mapped block events whose range was clamped to the end of a section.
    pub partial_block_events: usize,
    pub unmapped_addresses: Vec<u64>,
}

impl TraceImportSummary {
    pub fn mapped_events(&self) -> usize {
        self.mapped_instruction_events + self.mapped_block_events
    }

    pub fn total_events(&self) -> usize {
        self.instruction_events + self.block_events
    }

    pub fn is_incomplete(&self) -> bool {
        self.unmapped_events > 0 || self.partial_block_events > 0
    }
}

/// A trace mapped from runtime addresses to binary/file offsets.
#[derive(Clone, Debug, Default)]
pub struct TraceImport {
    pub data: TraceData,
    pub modules: Vec<TraceModule>,
    pub summary: TraceImportSummary,
}

impl TraceImport {
    /// Build coverage for one decoded instruction sequence.
    pub fn coverage(&self, instructions: &[inst_model::Instruction]) -> TraceCoverage {
        build_trace_coverage(instructions, &self.data)
    }

    /// One-line status suitable for the console and panel status bars.
    pub fn status_line(&self) -> String {
        let summary = &self.summary;
        let mut text = format!(
            "trace: {}/{} events mapped ({} instructions, {} blocks)",
            summary.mapped_events(),
            summary.total_events(),
            summary.mapped_instruction_events,
            summary.mapped_block_events,
        );
        if summary.unmapped_events > 0 {
            text.push_str(&format!(
                " · {} unmapped ({})",
                summary.unmapped_events,
                summary
                    .unmapped_addresses
                    .iter()
                    .take(4)
                    .map(|address| format!("{address:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            if summary.unmapped_addresses.len() > 4 {
                text.push_str(", …");
            }
        }
        if summary.unknown_module_events > 0 {
            text.push_str(&format!(
                " · {} unknown-module",
                summary.unknown_module_events
            ));
        }
        if summary.ambiguous_events > 0 {
            text.push_str(&format!(" · {} ambiguous", summary.ambiguous_events));
        }
        if summary.partial_block_events > 0 {
            text.push_str(&format!(
                " · {} block(s) clamped",
                summary.partial_block_events
            ));
        }
        if summary.is_incomplete() {
            text.push_str(" · incomplete");
        }
        text
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MappedPoint {
    stored: u64,
    file_offset: u64,
    section_end: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MapFailure {
    Unmapped,
    UnknownModule,
    Ambiguous,
}

fn map_relative(sections: &[Section], relative: u64) -> Option<MappedPoint> {
    sections.iter().find_map(|section| {
        let end = section.address.checked_add(section.size)?;
        (relative >= section.address && relative < end).then(|| MappedPoint {
            stored: relative,
            file_offset: section.offset + (relative - section.address),
            section_end: end,
        })
    })
}

fn map_direct(sections: &[Section], image_base: u64, address: u64) -> Option<MappedPoint> {
    map_relative(sections, address).or_else(|| {
        (image_base != 0)
            .then(|| address.checked_sub(image_base))
            .flatten()
            .and_then(|relative| map_relative(sections, relative))
    })
}

fn module_by_name<'a>(
    modules: &'a [TraceModule],
    name: &str,
) -> Result<&'a TraceModule, MapFailure> {
    modules
        .iter()
        .find(|module| module.name == name)
        .ok_or(MapFailure::UnknownModule)
}

fn check_module_size(module: &TraceModule, offset: u64, length: u64) -> Result<(), MapFailure> {
    if let Some(size) = module.size
        && offset
            .checked_add(length)
            .is_none_or(|end| end > size)
    {
        return Err(MapFailure::Unmapped);
    }
    Ok(())
}

fn map_module_offset(
    sections: &[Section],
    modules: &[TraceModule],
    module_name: Option<&str>,
    offset: u64,
    length: u64,
) -> Result<MappedPoint, MapFailure> {
    let module = match module_name {
        Some(name) => module_by_name(modules, name)?,
        None => {
            if modules.len() == 1 {
                &modules[0]
            } else {
                return Err(MapFailure::UnknownModule);
            }
        }
    };
    check_module_size(module, offset, length)?;
    map_relative(sections, offset).ok_or(MapFailure::Unmapped)
}

fn map_absolute(
    sections: &[Section],
    image_base: u64,
    modules: &[TraceModule],
    address: u64,
    length: u64,
) -> Result<MappedPoint, MapFailure> {
    if modules.is_empty() {
        return map_direct(sections, image_base, address).ok_or(MapFailure::Unmapped);
    }

    // Prefer modules whose declared runtime range contains the address.
    let ranged: Vec<&TraceModule> = modules
        .iter()
        .filter(|module| {
            module.size.is_some_and(|size| {
                address >= module.base && address < module.base.saturating_add(size)
            })
        })
        .collect();
    if !ranged.is_empty() {
        let mut matches = Vec::new();
        for module in ranged {
            let Some(relative) = address.checked_sub(module.base) else {
                continue;
            };
            if check_module_size(module, relative, length).is_ok()
                && let Some(mapped) = map_relative(sections, relative)
                && !matches.contains(&mapped)
            {
                matches.push(mapped);
            }
        }
        return match matches.as_slice() {
            [only] => Ok(*only),
            [] => Err(MapFailure::Unmapped),
            _ => Err(MapFailure::Ambiguous),
        };
    }

    // No declared range matched: try subtracting each base. A single unique
    // section hit is accepted; multiple hits are ambiguous and skipped.
    let mut matches = Vec::new();
    for module in modules {
        let Some(relative) = address.checked_sub(module.base) else {
            continue;
        };
        if check_module_size(module, relative, length).is_ok()
            && let Some(mapped) = map_relative(sections, relative)
            && !matches.contains(&mapped)
        {
            matches.push(mapped);
        }
    }
    match matches.as_slice() {
        [only] => Ok(*only),
        [] => Err(MapFailure::Unmapped),
        _ => Err(MapFailure::Ambiguous),
    }
}

fn record_failure(summary: &mut TraceImportSummary, failure: MapFailure, address: u64) {
    summary.unmapped_events += 1;
    match failure {
        MapFailure::UnknownModule => summary.unknown_module_events += 1,
        MapFailure::Ambiguous => summary.ambiguous_events += 1,
        MapFailure::Unmapped => {}
    }
    summary.unmapped_addresses.push(address);
}

/// Map a parsed trace through binary section metadata.
///
/// `sections` may include non-executable and executable sections; offsets are
/// relative to the original file. `image_base` is used only for direct PE
/// virtual-address events when no module base was supplied.
pub fn map_trace(parsed: &ParsedTrace, sections: &[Section], image_base: u64) -> TraceImport {
    let mut import = TraceImport {
        modules: parsed.modules.clone(),
        ..TraceImport::default()
    };
    import.summary.instruction_events = parsed.instructions.len();
    import.summary.block_events = parsed.blocks.len();

    for (location, count) in &parsed.instructions {
        let result = match location {
            RawLocation::Absolute(address) => map_absolute(
                sections,
                image_base,
                &parsed.modules,
                *address,
                0,
            ),
            RawLocation::ModuleOffset { module, offset } => map_module_offset(
                sections,
                &parsed.modules,
                module.as_deref(),
                *offset,
                0,
            ),
        };
        match result {
            Ok(mapped) => {
                import.data.add_instruction(mapped.stored, *count);
                import.summary.mapped_instruction_events += 1;
            }
            Err(failure) => record_failure(&mut import.summary, failure, location.display()),
        }
    }

    for (range, count) in &parsed.blocks {
        let result = match range {
            RawBlockRange::Absolute { start, end } => {
                let length = end.saturating_sub(*start);
                map_absolute(sections, image_base, &parsed.modules, *start, length)
                    .map(|mapped| (mapped, length))
            }
            RawBlockRange::ModuleOffset {
                module,
                start,
                end,
            } => {
                let length = end.saturating_sub(*start);
                map_module_offset(
                    sections,
                    &parsed.modules,
                    module.as_deref(),
                    *start,
                    length,
                )
                .map(|mapped| (mapped, length))
            }
        };
        match result {
            Ok((mapped, length)) => {
                let wanted_end = mapped.stored.saturating_add(length);
                let stored_end = wanted_end.min(mapped.section_end);
                if stored_end < wanted_end {
                    import.summary.partial_block_events += 1;
                }
                import.data.add_block(mapped.stored, stored_end, *count);
                import.summary.mapped_block_events += 1;
            }
            Err(failure) => {
                record_failure(&mut import.summary, failure, range.start_address());
            }
        }
    }
    import.summary.unmapped_addresses.sort_unstable();
    import.summary.unmapped_addresses.dedup();
    import
}

/// Convenience helper for callers that want all mapping diagnostics as JSON.
pub fn summary_json(import: &TraceImport) -> Value {
    let summary = &import.summary;
    serde_json::json!({
        "instruction_events": summary.instruction_events,
        "block_events": summary.block_events,
        "mapped_instruction_events": summary.mapped_instruction_events,
        "mapped_block_events": summary.mapped_block_events,
        "mapped_events": summary.mapped_events(),
        "unmapped_events": summary.unmapped_events,
        "unknown_module_events": summary.unknown_module_events,
        "ambiguous_events": summary.ambiguous_events,
        "partial_block_events": summary.partial_block_events,
        "unmapped_addresses": summary.unmapped_addresses,
        "incomplete": summary.is_incomplete(),
        "modules": import.modules.iter().map(|module| {
            serde_json::json!({
                "name": module.name,
                "base": module.base,
                "size": module.size,
            })
        }).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::Section;

    fn raw_section(len: u64) -> Section {
        crate::binary::raw_section(len)
    }

    fn pe_sections() -> Vec<Section> {
        vec![Section {
            name: ".text".into(),
            offset: 0x200,
            size: 0x100,
            address: 0x1000,
            executable: true,
        }]
    }

    #[test]
    fn parses_and_maps_direct_raw_file_trace() {
        let parsed = ParsedTrace::parse(
            r#"{
                "version": 1,
                "instructions": [
                    {"address": "0x10", "count": 4},
                    {"address": 32}
                ],
                "blocks": [{"start": "0x20", "end": "0x30", "count": 3}]
            }"#,
        )
        .unwrap();
        let import = map_trace(&parsed, &[raw_section(0x100)], 0);
        assert_eq!(import.data.instruction_counts.get(&0x10), Some(&4));
        assert_eq!(import.data.instruction_counts.get(&0x20), Some(&1));
        assert_eq!(import.data.block_counts.len(), 1);
        assert_eq!(import.data.block_counts[0].start, 0x20);
        assert_eq!(import.data.block_counts[0].end, 0x30);
        assert_eq!(import.data.block_counts[0].count, 3);
        assert_eq!(import.summary.mapped_instruction_events, 2);
        assert_eq!(import.summary.mapped_block_events, 1);
        assert!(!import.summary.is_incomplete());
    }

    #[test]
    fn maps_relocated_pe_module_runtime_addresses_to_file_offsets() {
        // PE-style stored section addresses are RVAs; runtime base includes
        // the preferred image base plus an ASLR slide.
        let parsed = ParsedTrace::parse(
            r#"{
                "version": 1,
                "modules": [
                    {"name": "app", "base": "0x7ff6a0000000", "size": "0x2000"}
                ],
                "instructions": [
                    {"address": "0x7ff6a0001040", "count": 8},
                    {"module": "app", "offset": "0x1050", "count": 2}
                ],
                "blocks": [
                    {"start": "0x7ff6a0001080", "end": "0x7ff6a0001090", "count": 5}
                ]
            }"#,
        )
        .unwrap();
        let import = map_trace(&parsed, &pe_sections(), 0x1_4000_0000);
        assert_eq!(import.data.instruction_counts.get(&0x1040), Some(&8));
        assert_eq!(import.data.instruction_counts.get(&0x1050), Some(&2));
        assert_eq!(import.data.block_counts[0].start, 0x1080);
        assert_eq!(import.data.block_counts[0].end, 0x1090);
        // File offset calculation: section.offset + (stored - section.address).
        let mapped = map_relative(&pe_sections(), 0x1040).unwrap();
        assert_eq!(mapped.file_offset, 0x200 + 0x40);
        assert_eq!(import.summary.mapped_events(), 3);
        assert!(!import.summary.is_incomplete());
    }

    #[test]
    fn maps_relocated_pie_elf_load_bias_and_handles_incomplete_trace() {
        let sections = vec![Section {
            name: ".text".into(),
            offset: 0x100,
            size: 0x20,
            address: 0x1000,
            executable: true,
        }];
        let parsed = ParsedTrace::parse(
            r#"{
                "modules": [{"name": "elf", "base": "0x555555554000"}],
                "instructions": [
                    {"address": "0x555555555004", "count": 7},
                    {"module": "missing", "offset": "0x1004", "count": 1},
                    {"address": "0x999999999999", "count": 1}
                ],
                "blocks": [
                    {"start": "0x555555555014", "end": "0x555555555030", "count": 2}
                ]
            }"#,
        )
        .unwrap();
        let import = map_trace(&parsed, &sections, 0);
        assert_eq!(import.data.instruction_counts.get(&0x1004), Some(&7));
        // Block end is clamped from 0x1030 to section end 0x1020.
        assert_eq!(import.data.block_counts[0].start, 0x1014);
        assert_eq!(import.data.block_counts[0].end, 0x1020);
        assert_eq!(import.summary.mapped_instruction_events, 1);
        assert_eq!(import.summary.mapped_block_events, 1);
        assert_eq!(import.summary.unmapped_events, 2);
        assert_eq!(import.summary.unknown_module_events, 1);
        assert_eq!(import.summary.partial_block_events, 1);
        assert!(import.summary.is_incomplete());
        assert_eq!(import.summary.unmapped_addresses, vec![0x1004, 0x999999999999]);
    }

    #[test]
    fn rejects_malformed_or_empty_traces_with_context() {
        assert!(ParsedTrace::parse("[]").unwrap_err().contains("JSON object"));
        assert!(ParsedTrace::parse("{}").unwrap_err().contains("no instruction"));
        let err = ParsedTrace::parse(
            r#"{"instructions": [{"address": "0x10", "count": -1}]}"#,
        )
        .unwrap_err();
        assert!(err.contains("instructions[0].count"), "{err}");
        let err = ParsedTrace::parse(
            r#"{"blocks": [{"start": 20, "end": 10}]}"#,
        )
        .unwrap_err();
        assert!(err.contains("greater than start"), "{err}");
    }

    #[test]
    fn ambiguous_runtime_absolute_event_is_unmapped_not_misapplied() {
        let sections = pe_sections();
        let parsed = ParsedTrace::parse(
            r#"{
                "modules": [
                    {"name": "a", "base": "0x100000"},
                    {"name": "b", "base": "0x200000"}
                ],
                "instructions": [{"address": "0x101040", "count": 1}]
            }"#,
        )
        .unwrap();
        let import = map_trace(&parsed, &sections, 0);
        // Only module a's base yields a section hit, so it maps uniquely.
        assert_eq!(import.data.instruction_counts.get(&0x1040), Some(&1));

        let parsed = ParsedTrace::parse(
            r#"{
                "modules": [
                    {"name": "a", "base": "0x101000"},
                    {"name": "b", "base": "0x101040"}
                ],
                "instructions": [{"address": "0x102040", "count": 1}]
            }"#,
        )
        .unwrap();
        let import = map_trace(&parsed, &sections, 0);
        assert!(import.data.instruction_counts.is_empty());
        assert_eq!(import.summary.ambiguous_events, 1);
        assert_eq!(import.summary.unmapped_events, 1);
    }
}
