//! Function identification, naming and call graph.
//!
//! Functions are contiguous runs of instructions split at direct call targets
//! and after terminal instructions (returns, traps, syscalls, unconditional
//! branches) unless the next instruction is an internal conditional-branch
//! target such as a cold block placed after the first return. Names come from
//! method metadata references when present, otherwise from the first
//! instruction address.

use std::collections::{BTreeMap, BTreeSet};

use inst_model::{Address, ControlFlow, Instruction, MetadataKind, Operand, Target};

use crate::references::{ReferenceKind, references};

/// One function: a contiguous run of instructions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// Sequential id (0, 1, 2, ...), ordered by first instruction address.
    pub id: u64,
    /// Display name: method metadata name when known, otherwise `sub_<addr>`.
    pub name: String,
    /// Address of the first instruction.
    pub start: u64,
    /// Address of the last instruction.
    pub end: u64,
    /// Number of instructions in the function.
    pub instruction_count: usize,
}

/// The kind of a call edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallKind {
    /// Target is a direct address.
    Direct,
    /// Target is register/memory indirect.
    Indirect,
    /// Target is a metadata token (managed method reference), not a code address.
    Metadata,
}

/// One call edge from an instruction to its target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallEdge {
    /// Address of the calling instruction.
    pub from: u64,
    /// Resolved direct target, when the edge is direct.
    pub to: Option<u64>,
    pub kind: CallKind,
}

/// A call edge mapped onto function ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionCallEdge {
    pub from: u64,
    pub to: Option<u64>,
}

/// Call graph built from an instruction sequence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallGraph {
    /// Functions ordered by first instruction address.
    pub functions: Vec<Function>,
    /// Callee function id -> calling function ids (deduplicated, sorted).
    pub callers: BTreeMap<u64, Vec<u64>>,
    /// Caller function id -> callee function ids (deduplicated, sorted).
    pub callees: BTreeMap<u64, Vec<u64>>,
    /// Calls whose target lies outside the analyzed instruction set.
    pub external_calls: Vec<CallEdge>,
}

/// Extra structure discovered before function identification: known entry
/// points and branch targets that belong to an existing function (for example
/// switch/jump-table case labels).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionHints {
    pub starts: BTreeSet<u64>,
    pub internal_targets: BTreeSet<u64>,
    /// Split functions at address holes in the instruction list (recursive
    /// discovery omits unreachable data between functions).
    pub split_gaps: bool,
}

impl CallGraph {
    /// Build the function list and call graph from decoded instructions.
    pub fn build(instructions: &[Instruction]) -> Self {
        Self::build_with_names(instructions, &BTreeMap::new())
    }

    /// Build the function list and call graph, naming functions from an
    /// address -> symbol map where metadata does not supply a name.
    pub fn build_with_names(
        instructions: &[Instruction],
        names: &BTreeMap<u64, String>,
    ) -> Self {
        Self::build_with_hints(instructions, names, &FunctionHints::default())
    }

    /// Build the function list and call graph using discovery hints.
    pub fn build_with_hints(
        instructions: &[Instruction],
        names: &BTreeMap<u64, String>,
        hints: &FunctionHints,
    ) -> Self {
        let functions = identify_functions_with_hints(instructions, names, hints);
        let mut callers: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        let mut callees: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        let mut external_calls = Vec::new();
        for edge in call_edges(instructions) {
            let Some(from) = function_id_at(&functions, edge.from) else {
                continue;
            };
            if edge.kind == CallKind::Metadata {
                external_calls.push(edge);
                continue;
            }
            match edge.to.and_then(|to| function_id_at(&functions, to)) {
                Some(to) => {
                    callees.entry(from).or_default().insert(to);
                    callers.entry(to).or_default().insert(from);
                }
                None => {
                    if edge.to.is_some() || edge.kind == CallKind::Indirect {
                        external_calls.push(edge);
                    }
                }
            }
        }
        Self {
            functions,
            callers: callers
                .into_iter()
                .map(|(k, v)| (k, v.into_iter().collect()))
                .collect(),
            callees: callees
                .into_iter()
                .map(|(k, v)| (k, v.into_iter().collect()))
                .collect(),
            external_calls,
        }
    }

    /// Function ids called by `function_id`.
    pub fn callees_of(&self, function_id: u64) -> &[u64] {
        self.callees.get(&function_id).map_or(&[], Vec::as_slice)
    }

    /// Function ids that call `function_id`.
    pub fn callers_of(&self, function_id: u64) -> &[u64] {
        self.callers.get(&function_id).map_or(&[], Vec::as_slice)
    }

    /// Look up a function by its start address.
    pub fn function_by_address(&self, address: u64) -> Option<&Function> {
        self.functions
            .iter()
            .find(|f| address >= f.start && address <= f.end)
    }
}

fn is_terminal(instruction: &Instruction) -> bool {
    match &instruction.control_flow {
        ControlFlow::Return | ControlFlow::Trap | ControlFlow::Syscall => true,
        ControlFlow::Branch { condition, .. } => *condition == inst_model::Condition::Always,
        _ => false,
    }
}

/// Direct call target: only calls (and method metadata) introduce function
/// entries. Branch targets are usually internal basic blocks of the same
/// function and must not split it.
fn direct_call_target(instruction: &Instruction) -> Option<u64> {
    if let ControlFlow::Call { target } = &instruction.control_flow
        && let Target::Direct(address) = target
    {
        return Some(address_of_value(*address));
    }
    None
}

fn address_of_value(address: Address) -> u64 {
    match address {
        Address::Virtual(v) | Address::FileOffset(v) => v,
        Address::MethodOffset(v) => v as u64,
    }
}

fn address_of(instruction: &Instruction) -> u64 {
    address_of_value(instruction.address)
}

fn target_addresses(instructions: &[Instruction]) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for instruction in instructions {
        if let Some(address) = direct_call_target(instruction) {
            out.insert(address);
        }
    }
    out
}

/// Addresses targeted by conditional branches. These remain part of the
/// current function even when they land after an early `ret` (cold blocks).
fn conditional_branch_targets(instructions: &[Instruction]) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for instruction in instructions {
        if let ControlFlow::Branch {
            target: Target::Direct(address),
            condition,
        } = &instruction.control_flow
            && *condition != inst_model::Condition::Always
        {
            out.insert(address_of_value(*address));
        }
    }
    out
}

/// Method name carried by a metadata reference at or near a function start,
/// then a symbol-table name at the start address, else `sub_<addr>`.
fn function_name(
    slice: &[Instruction],
    start: u64,
    names: &BTreeMap<u64, String>,
) -> String {
    if let Some(name) = names.get(&start) {
        return name.clone();
    }
    for instruction in slice {
        for entry in &instruction.operands {
            if let Operand::MetadataRef(meta) = &entry.operand
                && let Some(name) = &meta.name
            {
                return name.to_string();
            }
        }
    }
    format!("sub_{start:x}")
}

fn function_id_at(functions: &[Function], address: u64) -> Option<u64> {
    functions
        .iter()
        .find(|f| address >= f.start && address <= f.end)
        .map(|f| f.id)
}

/// Identify functions in a decoded instruction sequence.
pub fn identify_functions(instructions: &[Instruction]) -> Vec<Function> {
    identify_functions_with_names(instructions, &BTreeMap::new())
}

/// Identify functions, applying symbol names at function start addresses.
pub fn identify_functions_with_names(
    instructions: &[Instruction],
    names: &BTreeMap<u64, String>,
) -> Vec<Function> {
    identify_functions_with_hints(instructions, names, &FunctionHints::default())
}

/// Identify functions with explicit discovery hints for entry points and
/// intra-function branch targets.
pub fn identify_functions_with_hints(
    instructions: &[Instruction],
    names: &BTreeMap<u64, String>,
    hints: &FunctionHints,
) -> Vec<Function> {
    if instructions.is_empty() {
        return Vec::new();
    }
    let call_targets = target_addresses(instructions);
    let mut branch_targets = conditional_branch_targets(instructions);
    branch_targets.extend(hints.internal_targets.iter().copied());
    let mut starts: Vec<usize> = vec![0];
    for index in 1..instructions.len() {
        let current = &instructions[index];
        let address = address_of(current);
        let previous = &instructions[index - 1];
        // A hole between decoded instructions (data or unreachable padding)
        // always separates functions.
        let previous_end = address_of(previous).saturating_add(previous.size as u64);
        let gap = hints.split_gaps && address > previous_end && !branch_targets.contains(&address);
        // Runs of traps are padding between functions (e.g. Go's `int3`),
        // not separate one-instruction functions.
        let padding_run = matches!(previous.control_flow, ControlFlow::Trap)
            && matches!(current.control_flow, ControlFlow::Trap);
        let after_terminal = is_terminal(previous)
            && !branch_targets.contains(&address)
            && !padding_run;
        // Imported function symbols and discovered roots delimit functions
        // even without calls.
        let symbol_boundary = names.contains_key(&address) || hints.starts.contains(&address);
        if call_targets.contains(&address) || after_terminal || symbol_boundary || gap {
            starts.push(index);
        }
    }
    let mut out = Vec::new();
    for i in 0..starts.len() {
        let start_idx = starts[i];
        let end_idx = if i + 1 < starts.len() {
            starts[i + 1]
        } else {
            instructions.len()
        };
        let slice = &instructions[start_idx..end_idx];
        if slice.is_empty() {
            continue;
        }
        let start = address_of(slice.first().unwrap());
        out.push(Function {
            id: i as u64,
            name: function_name(slice, start, names),
            start,
            end: address_of(slice.last().unwrap()),
            instruction_count: slice.len(),
        });
    }
    out
}

/// Collect call edges from control flow.
///
/// Managed call instructions carry their target in a method metadata
/// reference while control flow only knows the target is indirect; in that
/// case the metadata token is the single resolved call edge.
pub fn call_edges(instructions: &[Instruction]) -> Vec<CallEdge> {
    let mut out = Vec::new();
    for instruction in instructions {
        let mut metadata_calls = false;
        for entry in &instruction.operands {
            if let Operand::MetadataRef(meta) = &entry.operand
                && meta.kind == MetadataKind::Method
            {
                metadata_calls = true;
                out.push(CallEdge {
                    from: address_of(instruction),
                    to: Some(meta.token as u64),
                    kind: CallKind::Metadata,
                });
            }
        }
        if let ControlFlow::Call { target } = &instruction.control_flow {
            match target {
                Target::Direct(address) => out.push(CallEdge {
                    from: address_of(instruction),
                    to: Some(address_of_value(*address)),
                    kind: CallKind::Direct,
                }),
                _ if metadata_calls => {}
                _ => out.push(CallEdge {
                    from: address_of(instruction),
                    to: indirect_call_target(instruction),
                    kind: CallKind::Indirect,
                }),
            }
        }
    }
    out
}

/// For an indirect call through a memory operand (`call [rip+disp]` / IAT
/// slot), resolve the referenced slot address from the common operand facts.
fn indirect_call_target(instruction: &Instruction) -> Option<u64> {
    if !matches!(
        &instruction.control_flow,
        ControlFlow::Call { target } if !matches!(target, Target::Direct(_))
    ) {
        return None;
    }
    references(instruction)
        .into_iter()
        .find(|reference| reference.kind == ReferenceKind::CallTarget)
        .map(|reference| reference.address)
}

/// Function id containing `address`, if any.
pub fn function_containing(instructions: &[Instruction], address: u64) -> Option<u64> {
    let functions = identify_functions(instructions);
    function_id_at(&functions, address)
}

/// Map call edges onto functions.
pub fn function_call_edges(instructions: &[Instruction]) -> Vec<FunctionCallEdge> {
    let graph = CallGraph::build(instructions);
    let mut out = Vec::new();
    for (callee, callers) in &graph.callers {
        for caller in callers {
            out.push(FunctionCallEdge {
                from: *caller,
                to: Some(*callee),
            });
        }
    }
    // Preserve original instruction order for deterministic output.
    let mut ordered = Vec::new();
    for edge in call_edges(instructions) {
        let from = function_id_at(&graph.functions, edge.from);
        let to = if edge.kind == CallKind::Metadata {
            None
        } else {
            edge.to.and_then(|t| function_id_at(&graph.functions, t))
        };
        if let Some(from) = from {
            ordered.push(FunctionCallEdge { from, to });
        }
    }
    let _ = out;
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{InstructionSet, MetadataKind, MetadataRef, OperandAccess, OperandEntry};

    fn insn(address: u64, control_flow: ControlFlow) -> Instruction {
        Instruction::new(
            Address::Virtual(address),
            4,
            InstructionSet::X86_64,
            "op",
            0,
        )
        .with_control_flow(control_flow)
    }

    #[test]
    fn identifies_functions_and_calls() {
        let insns = vec![
            insn(
                0x1000,
                ControlFlow::Call {
                    target: Target::Direct(Address::Virtual(0x2000)),
                },
            ),
            insn(0x1005, ControlFlow::Return),
            insn(0x2000, ControlFlow::Return),
        ];
        let funcs = identify_functions(&insns);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].start, 0x1000);
        assert_eq!(funcs[0].name, "sub_1000");
        assert_eq!(funcs[1].start, 0x2000);

        let graph = CallGraph::build(&insns);
        assert_eq!(graph.callees_of(0), [1]);
        assert_eq!(graph.callers_of(1), [0]);

        let edges = function_call_edges(&insns);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].from, 0);
        assert_eq!(edges[0].to, Some(1));
    }

    #[test]
    fn names_managed_functions_from_metadata_and_records_external_calls() {
        let method_call =
            Instruction::new(Address::MethodOffset(0), 1, InstructionSet::Clr, "call", 0)
                .with_control_flow(ControlFlow::Call {
                    target: Target::Direct(Address::MethodOffset(0x40)),
                })
                .with_operand(OperandEntry::explicit(
                    Operand::MetadataRef(MetadataRef {
                        kind: MetadataKind::Method,
                        token: 0x0A000001,
                        name: Some("System.Console::WriteLine".into()),
                        owner: None,
                    }),
                    OperandAccess::READ,
                ));
        let ret = Instruction::new(Address::MethodOffset(5), 1, InstructionSet::Clr, "ret", 0)
            .with_control_flow(ControlFlow::Return);
        let callee = Instruction::new(
            Address::MethodOffset(0x40),
            1,
            InstructionSet::Clr,
            "ret",
            0,
        )
        .with_control_flow(ControlFlow::Return);

        let graph = CallGraph::build(&[method_call, ret, callee]);
        assert_eq!(graph.functions[0].name, "System.Console::WriteLine");
        // Two call edges: control flow to 0x40 and metadata token 0x0A000001
        // which lies outside the analyzed set.
        assert_eq!(graph.callees_of(0), [1]);
        assert_eq!(graph.external_calls.len(), 1);
    }

    #[test]
    fn indirect_memory_call_resolves_slot_and_import_name() {
        use inst_model::{
            AddressingMode, InstructionSet, Memory, Register, RegisterClass,
        };
        let rip = Register::new(InstructionSet::X86_64, RegisterClass::InstructionPointer, 0, 64);
        let call = Instruction::new(Address::Virtual(0x1000), 6, InstructionSet::X86_64, "call", 0)
            .with_control_flow(ControlFlow::Call {
                target: Target::Indirect,
            })
            .with_operand(OperandEntry::explicit(
                Operand::Memory(
                    Memory::new(AddressingMode::PcRelative)
                        .base(rip)
                        .displacement(0x100),
                ),
                OperandAccess::READ,
            ));
        let ret = insn(0x1006, ControlFlow::Return);
        let names = BTreeMap::from([(0x1106, "__libc_start_main".to_string())]);
        let graph = CallGraph::build_with_names(&[call, ret], &names);
        let edge = graph
            .external_calls
            .iter()
            .find(|edge| edge.from == 0x1000)
            .expect("indirect external call recorded");
        assert_eq!(edge.kind, CallKind::Indirect);
        assert_eq!(edge.to, Some(0x1106));
    }

    #[test]
    fn cold_block_after_ret_stays_in_same_function() {
        let insns = vec![
            insn(0x1000, ControlFlow::Sequential),
            insn(
                0x1002,
                ControlFlow::Branch {
                    target: Target::Direct(Address::Virtual(0x1008)),
                    condition: inst_model::Condition::Conditional,
                },
            ),
            insn(0x1004, ControlFlow::Return),
            insn(0x1008, ControlFlow::Sequential),
            insn(0x100a, ControlFlow::Return),
        ];
        let funcs = identify_functions(&insns);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].start, 0x1000);
        assert_eq!(funcs[0].end, 0x100a);
        assert_eq!(funcs[0].instruction_count, 5);
    }

    #[test]
    fn call_target_starts_a_new_function() {
        let insns = vec![
            insn(0x1000, ControlFlow::Sequential),
            insn(
                0x1002,
                ControlFlow::Call {
                    target: Target::Direct(Address::Virtual(0x1010)),
                },
            ),
            insn(0x1004, ControlFlow::Return),
            insn(0x1010, ControlFlow::Sequential),
            insn(0x1012, ControlFlow::Return),
        ];
        let funcs = identify_functions(&insns);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].start, 0x1000);
        assert_eq!(funcs[1].start, 0x1010);
    }

    #[test]
    fn symbol_names_start_functions_and_name_them() {
        let insns = vec![
            insn(0x1000, ControlFlow::Sequential),
            insn(
                0x1004,
                ControlFlow::Call {
                    target: Target::Direct(Address::Virtual(0x2000)),
                },
            ),
            insn(0x1008, ControlFlow::Return),
            insn(0x2000, ControlFlow::Return),
        ];
        let names = BTreeMap::from([
            (0x1000, "caller".to_string()),
            (0x1004, "callee".to_string()),
            (0x2000, "external".to_string()),
        ]);
        let funcs = identify_functions_with_names(&insns, &names);
        assert_eq!(funcs.len(), 3);
        assert_eq!(funcs[0].name, "caller");
        assert_eq!(funcs[0].start, 0x1000);
        assert_eq!(funcs[1].name, "callee");
        assert_eq!(funcs[1].start, 0x1004);
        assert_eq!(funcs[2].name, "external");

        let graph = CallGraph::build_with_names(&insns, &names);
        assert_eq!(graph.callees_of(1), [2]);
        assert_eq!(graph.callers_of(2), [1]);
    }

    #[test]
    fn consecutive_traps_form_one_padding_function() {
        let trap = |address| insn(address, ControlFlow::Trap);
        let insns = vec![
            insn(0x1000, ControlFlow::Return),
            trap(0x1001),
            trap(0x1002),
            trap(0x1003),
            insn(0x1004, ControlFlow::Return),
        ];
        let funcs = identify_functions(&insns);
        assert_eq!(funcs.len(), 3);
        assert_eq!(funcs[0].start, 0x1000);
        assert_eq!(funcs[1].start, 0x1001);
        assert_eq!(funcs[2].start, 0x1004);
        assert_eq!(funcs[1].instruction_count, 3);
    }

    #[test]
    fn internal_branch_targets_do_not_split_a_function() {
        let insns = vec![
            insn(0x1000, ControlFlow::Sequential),
            insn(
                0x1002,
                ControlFlow::Branch {
                    target: Target::Direct(Address::Virtual(0x1004)),
                    condition: inst_model::Condition::Conditional,
                },
            ),
            insn(0x1004, ControlFlow::Return),
        ];
        let funcs = identify_functions(&insns);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].start, 0x1000);
        assert_eq!(funcs[0].end, 0x1004);
        assert_eq!(funcs[0].instruction_count, 3);
    }
}
