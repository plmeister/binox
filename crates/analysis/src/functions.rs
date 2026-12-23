//! Function identification and call graph.

use std::collections::BTreeSet;

use inst_model::{
    Address, ControlFlow, Instruction, Target,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub id: u64,
    pub start: u64,
    pub end: u64,
    pub instruction_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallKind {
    Direct,
    Indirect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallEdge {
    pub from: u64,
    pub to: Option<u64>,
    pub kind: CallKind,
}

fn is_terminal(instruction: &Instruction) -> bool {
    match &instruction.control_flow {
        ControlFlow::Return | ControlFlow::Trap | ControlFlow::Syscall => true,
        ControlFlow::Branch { condition, .. } => *condition == inst_model::Condition::Always,
        _ => false,
    }
}

fn direct_target(instruction: &Instruction) -> Option<u64> {
    let target = match &instruction.control_flow {
        ControlFlow::Branch { target, .. } | ControlFlow::Call { target } => target,
        ControlFlow::IndirectBranch { target } => target,
        _ => return None,
    };
    match target {
        Target::Direct(address) => match address {
            Address::Virtual(v) | Address::FileOffset(v) => Some(*v),
            Address::MethodOffset(v) => Some(*v as u64),
        },
        _ => None,
    }
}

fn target_addresses(instructions: &[Instruction]) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for instruction in instructions {
        if let Some(address) = direct_target(instruction) {
            out.insert(address);
        }
    }
    out
}

fn address_of(instruction: &Instruction) -> u64 {
    match instruction.address {
        Address::FileOffset(v) | Address::Virtual(v) => v,
        Address::MethodOffset(v) => v as u64,
    }
}

pub fn identify_functions(instructions: &[Instruction]) -> Vec<Function> {
    if instructions.is_empty() {
        return Vec::new();
    }
    let targets = target_addresses(instructions);
    let mut starts: Vec<usize> = vec![0];
    for index in 1..instructions.len() {
        if is_terminal(&instructions[index - 1]) || targets.contains(&address_of(&instructions[index])) {
            starts.push(index);
        }
    }
    let mut out = Vec::new();
    for i in 0..starts.len() {
        let start_idx = starts[i];
        let end_idx = if i + 1 < starts.len() { starts[i + 1] } else { instructions.len() };
        let slice = &instructions[start_idx..end_idx];
        if slice.is_empty() {
            continue;
        }
        out.push(Function {
            id: i as u64,
            start: address_of(slice.first().unwrap()),
            end: address_of(slice.last().unwrap()),
            instruction_count: slice.len(),
        });
    }
    out
}

pub fn call_edges(instructions: &[Instruction]) -> Vec<CallEdge> {
    let mut out = Vec::new();
    for instruction in instructions {
        if let ControlFlow::Call { target } = &instruction.control_flow {
            match target {
                Target::Direct(address) => {
                    let to = match address {
                        Address::Virtual(v) | Address::FileOffset(v) => Some(*v),
                        Address::MethodOffset(v) => Some(*v as u64),
                    };
                    out.push(CallEdge {
                        from: address_of(instruction),
                        to,
                        kind: CallKind::Direct,
                    });
                }
                _ => out.push(CallEdge {
                    from: address_of(instruction),
                    to: None,
                    kind: CallKind::Indirect,
                }),
            }
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionCallEdge {
    pub from: u64,
    pub to: Option<u64>,
}

pub fn function_containing(instructions: &[Instruction], address: u64) -> Option<u64> {
    let functions = identify_functions(instructions);
    functions
        .iter()
        .find(|f| address >= f.start && address <= f.end)
        .map(|f| f.id)
}

pub fn function_call_edges(instructions: &[Instruction]) -> Vec<FunctionCallEdge> {
    let mut out = Vec::new();
    for edge in call_edges(instructions) {
        let from = function_containing(instructions, edge.from).unwrap_or(0);
        let to = edge.to.and_then(|t| function_containing(instructions, t));
        out.push(FunctionCallEdge { from, to });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{InstructionSet};

    fn insn(address: u64, control_flow: ControlFlow) -> Instruction {
        Instruction::new(Address::Virtual(address), 4, InstructionSet::X86_64, "op", 0)
            .with_control_flow(control_flow)
    }

    #[test]
    fn identifies_functions_and_calls() {
        let insns = vec![
            insn(0x1000, ControlFlow::Call { target: Target::Direct(Address::Virtual(0x2000)) }),
            insn(0x1005, ControlFlow::Return),
            insn(0x2000, ControlFlow::Return),
        ];
        let funcs = identify_functions(&insns);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].start, 0x1000);
        assert_eq!(funcs[1].start, 0x2000);

        let edges = function_call_edges(&insns);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].from, 0);
        assert_eq!(edges[0].to, Some(1));
    }
}
