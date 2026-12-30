//! Call-edge extraction and function edge mapping.

use inst_model::{ControlFlow, Instruction, MetadataKind, Operand};

use crate::references::{ReferenceKind, references};

use super::identify::{
    address_of, address_of_value, function_id_at, identify_functions,
};
use super::model::{CallEdge, CallKind, CallGraph, FunctionCallEdge};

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
            match instruction.resolved_target(*target) {
                Some(address) => out.push(CallEdge {
                    from: address_of(instruction),
                    to: Some(address_of_value(address)),
                    kind: CallKind::Direct,
                }),
                None if metadata_calls => {}
                None => out.push(CallEdge {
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
        ControlFlow::Call { target } if !target.is_direct()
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
