//! Execution-trace coverage over decoded instruction facts.
//!
//! This module is architecture- and format-independent: callers first map a
//! runtime trace to binary addresses (see the application's trace importer),
//! then [`build_trace_coverage`] combines explicit instruction counts and
//! basic-block range counts with a CFG built from [`inst_model::Instruction`]
//! facts. Incomplete traces are expected: events that do not match a decoded
//! instruction or block are reported in the result instead of failing.

use std::collections::BTreeMap;

use inst_model::{Address, Instruction};

use crate::cfg::build_cfg;

/// One basic-block execution count in binary address space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceBlockRange {
    pub start: u64,
    /// Exclusive end address.
    pub end: u64,
    pub count: u64,
}

/// Mapped trace counts consumed by coverage and presentation code.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceData {
    /// Explicit per-instruction counts keyed by binary address.
    pub instruction_counts: BTreeMap<u64, u64>,
    /// Explicit basic-block range counts.
    pub block_counts: Vec<TraceBlockRange>,
}

impl TraceData {
    pub fn add_instruction(&mut self, address: u64, count: u64) {
        *self.instruction_counts.entry(address).or_default() = self
            .instruction_counts
            .get(&address)
            .copied()
            .unwrap_or(0)
            .saturating_add(count);
    }

    pub fn add_block(&mut self, start: u64, end: u64, count: u64) {
        self.block_counts.push(TraceBlockRange { start, end, count });
    }

    pub fn is_empty(&self) -> bool {
        self.instruction_counts.is_empty() && self.block_counts.is_empty()
    }
}

/// Coverage for one decoded instruction sequence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceCoverage {
    /// Execution count for every decoded instruction address (0 when not
    /// executed). Block-only counts are propagated to the block's instructions.
    pub instruction_counts: BTreeMap<u64, u64>,
    /// Every CFG block with its execution count (0 when not executed).
    pub blocks: Vec<TraceBlockCoverage>,
    pub total_instructions: usize,
    pub executed_instructions: usize,
    pub total_blocks: usize,
    pub executed_blocks: usize,
    /// Sum of per-instruction counts (block counts are repeated per covered
    /// instruction when no explicit instruction count overrides them).
    pub dynamic_instruction_count: u64,
    pub matched_instruction_events: usize,
    pub unmatched_instruction_events: usize,
    pub unmatched_instruction_addresses: Vec<u64>,
    pub matched_block_events: usize,
    pub unmatched_block_events: usize,
}

/// One CFG block's trace count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceBlockCoverage {
    pub block: usize,
    pub start: u64,
    pub end: u64,
    pub count: u64,
}

impl TraceCoverage {
    /// Count for an instruction at `address`, including unexecuted decoded
    /// instructions (`Some(0)`) when coverage is available.
    pub fn instruction_count(&self, address: u64) -> Option<u64> {
        self.instruction_counts.get(&address).copied()
    }

    /// Count for the block whose address range contains `address`.
    pub fn block_count_at(&self, address: u64) -> Option<u64> {
        self.blocks
            .iter()
            .find(|block| address >= block.start && address < block.end)
            .map(|block| block.count)
    }

    /// Count for a block identified by its start address.
    pub fn block_count_by_start(&self, start: u64) -> Option<u64> {
        self.blocks
            .iter()
            .find(|block| block.start == start)
            .map(|block| block.count)
    }

    /// Match a local CFG block to its whole-sequence coverage block. Exact
    /// start matches win; otherwise the overlapping covered block is used so
    /// function-split CFGs still show counts.
    pub fn block_count_for_range(&self, start: u64, end: u64) -> Option<u64> {
        if let Some(block) = self.blocks.iter().find(|block| block.start == start) {
            return Some(block.count);
        }
        self.blocks
            .iter()
            .find(|block| block.start < end && block.end > start)
            .map(|block| block.count)
    }

    /// Summarize blocks whose start lies in `start..=end`.
    pub fn block_summary(&self, start: u64, end: u64) -> (usize, usize, u64) {
        let mut total = 0usize;
        let mut executed = 0usize;
        let mut hits = 0u64;
        for block in &self.blocks {
            if block.start >= start && block.start <= end {
                total += 1;
                if block.count > 0 {
                    executed += 1;
                }
                hits = hits.saturating_add(block.count);
            }
        }
        (executed, total, hits)
    }

    /// Unexecuted blocks, useful for coverage summaries.
    pub fn unexecuted_blocks(&self) -> impl Iterator<Item = &TraceBlockCoverage> {
        self.blocks.iter().filter(|block| block.count == 0)
    }
}

/// Build coverage for `instructions` from mapped trace counts.
pub fn build_trace_coverage(instructions: &[Instruction], trace: &TraceData) -> TraceCoverage {
    let cfg = build_cfg(instructions);
    let addresses: Vec<u64> = instructions
        .iter()
        .map(|instruction| address_value(instruction.address))
        .collect();
    let ends: Vec<u64> = instructions
        .iter()
        .map(|instruction| {
            address_value(instruction.address).saturating_add(instruction.size as u64)
        })
        .collect();

    // Match explicit instruction events. Exact starts are preferred; an event
    // in the middle of a decoded instruction is attributed to that instruction
    // so slightly rounded runtime samples still count.
    let mut explicit_instructions: BTreeMap<u64, u64> = BTreeMap::new();
    let mut coverage = TraceCoverage::default();
    for (&address, &count) in &trace.instruction_counts {
        let matched = addresses
            .iter()
            .position(|candidate| *candidate == address)
            .or_else(|| {
                addresses.iter().enumerate().find_map(|(index, candidate)| {
                    (address >= *candidate && address < ends[index]).then_some(index)
                })
            });
        if let Some(index) = matched {
            let instruction_address = addresses[index];
            *explicit_instructions.entry(instruction_address).or_default() =
                explicit_instructions
                    .get(&instruction_address)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(count);
            coverage.matched_instruction_events += 1;
        } else {
            coverage.unmatched_instruction_events += 1;
            coverage.unmatched_instruction_addresses.push(address);
        }
    }
    coverage
        .unmatched_instruction_addresses
        .sort_unstable();
    coverage.unmatched_instruction_addresses.dedup();

    // Assign explicit block events to the CFG block containing their start.
    let mut explicit_blocks: BTreeMap<usize, u64> = BTreeMap::new();
    for event in &trace.block_counts {
        let Some(block) = cfg.blocks.iter().find(|block| {
            let start = address_value(block.start);
            let end = address_value(block.end);
            event.start >= start && event.start < end
        }) else {
            coverage.unmatched_block_events += 1;
            continue;
        };
        *explicit_blocks.entry(block.id).or_default() = explicit_blocks
            .get(&block.id)
            .copied()
            .unwrap_or(0)
            .saturating_add(event.count);
        coverage.matched_block_events += 1;
    }

    // Final per-block count: explicit block events win, otherwise derive from
    // explicit instruction counts in the block using the highest count.
    let mut block_counts: BTreeMap<usize, u64> = BTreeMap::new();
    let mut blocks = Vec::with_capacity(cfg.blocks.len());
    for block in &cfg.blocks {
        let start = address_value(block.start);
        let end = address_value(block.end);
        let count = explicit_blocks.get(&block.id).copied().unwrap_or_else(|| {
            block
                .instructions
                .clone()
                .filter_map(|index| explicit_instructions.get(&addresses[index]))
                .copied()
                .max()
                .unwrap_or(0)
        });
        block_counts.insert(block.id, count);
        blocks.push(TraceBlockCoverage {
            block: block.id,
            start,
            end,
            count,
        });
    }

    // Per-instruction counts: explicit event wins, otherwise inherit the
    // containing block's count. Every decoded instruction gets an entry.
    for (index, address) in addresses.iter().enumerate() {
        let inherited = cfg
            .blocks
            .iter()
            .find(|block| {
                index >= block.instructions.start && index < block.instructions.end
            })
            .and_then(|block| block_counts.get(&block.id))
            .copied()
            .unwrap_or(0);
        let count = explicit_instructions
            .get(address)
            .copied()
            .unwrap_or(inherited);
        coverage.instruction_counts.insert(*address, count);
        coverage.dynamic_instruction_count = coverage
            .dynamic_instruction_count
            .saturating_add(count);
        if count > 0 {
            coverage.executed_instructions += 1;
        }
    }

    coverage.total_instructions = instructions.len();
    coverage.total_blocks = blocks.len();
    coverage.executed_blocks = blocks.iter().filter(|block| block.count > 0).count();
    coverage.blocks = blocks;
    coverage
}

fn address_value(address: Address) -> u64 {
    match address {
        Address::Virtual(value) | Address::FileOffset(value) => value,
        Address::MethodOffset(value) => value as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{ControlFlow, InstructionSet};

    fn cfg_instructions() -> Vec<Instruction> {
        // 0x1000: conditional branch to 0x1008; fallthrough at 0x1005;
        // 0x1008: ret; 0x1009: nop (unreachable trailing block).
        vec![
            Instruction::new(Address::Virtual(0x1000), 5, InstructionSet::X86_64, "jcc", 0)
                .with_control_flow(ControlFlow::Branch {
                    target: inst_model::Target::Direct(Address::Virtual(0x1008)),
                    condition: inst_model::Condition::Conditional,
                }),
            Instruction::new(Address::Virtual(0x1005), 3, InstructionSet::X86_64, "mov", 0),
            Instruction::new(Address::Virtual(0x1008), 1, InstructionSet::X86_64, "ret", 0)
                .with_control_flow(ControlFlow::Return),
            Instruction::new(Address::Virtual(0x1009), 1, InstructionSet::X86_64, "nop", 0),
        ]
    }

    #[test]
    fn combines_instruction_and_block_counts_without_requiring_complete_data() {
        let instructions = cfg_instructions();
        let mut trace = TraceData::default();
        trace.add_instruction(0x1000, 5);
        trace.add_block(0x1008, 0x1009, 2);
        trace.add_instruction(0xDEAD, 9);
        trace.add_block(0x2000, 0x2010, 4);

        let coverage = build_trace_coverage(&instructions, &trace);
        assert_eq!(coverage.total_instructions, 4);
        assert_eq!(coverage.total_blocks, 4);
        assert_eq!(coverage.instruction_count(0x1000), Some(5));
        // Block count propagates to the ret in that block.
        assert_eq!(coverage.instruction_count(0x1008), Some(2));
        // Unexecuted fallthrough and trailing blocks still have explicit zero.
        assert_eq!(coverage.instruction_count(0x1005), Some(0));
        assert_eq!(coverage.instruction_count(0x1009), Some(0));
        assert_eq!(coverage.executed_instructions, 2);
        assert_eq!(coverage.executed_blocks, 2);
        assert_eq!(coverage.matched_instruction_events, 1);
        assert_eq!(coverage.unmatched_instruction_events, 1);
        assert_eq!(coverage.unmatched_instruction_addresses, vec![0xDEAD]);
        assert_eq!(coverage.matched_block_events, 1);
        assert_eq!(coverage.unmatched_block_events, 1);
        assert_eq!(coverage.block_count_for_range(0x1008, 0x1009), Some(2));
        assert_eq!(coverage.block_summary(0x1000, 0x1009), (2, 4, 7));
    }

    #[test]
    fn derives_block_counts_from_instruction_samples_when_block_events_absent() {
        let instructions = cfg_instructions();
        let mut trace = TraceData::default();
        trace.add_instruction(0x1000, 7);
        trace.add_instruction(0x1005, 3);
        // A mid-instruction sample is still attributed to its instruction.
        trace.add_instruction(0x1007, 1);

        let coverage = build_trace_coverage(&instructions, &trace);
        assert_eq!(coverage.instruction_count(0x1000), Some(7));
        assert_eq!(coverage.instruction_count(0x1005), Some(4));
        assert_eq!(coverage.block_count_at(0x1000), Some(7));
        assert_eq!(coverage.block_count_at(0x1005), Some(4));
        assert_eq!(coverage.block_count_at(0x1008), Some(0));
        assert_eq!(coverage.matched_instruction_events, 3);
        assert_eq!(coverage.unmatched_instruction_events, 0);
    }
}
