//! Register def-use chains and reaching definitions over the CFG.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use inst_model::{Instruction, Register};

use crate::cfg::{Cfg, build_cfg};
use crate::effects::{RegisterKey, analyze_instruction};

/// A register definition (write or read-write destination).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefSite {
    pub instruction: usize,
    pub register: Register,
    pub key: RegisterKey,
    /// Definition ids that this write overwrites without an intervening use
    /// (including definitions arriving on multiple CFG paths).
    pub overwritten: Vec<usize>,
}

/// A register use together with every definition that can reach it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UseSite {
    pub instruction: usize,
    pub register: Register,
    pub key: RegisterKey,
    pub reaching_definitions: Vec<usize>,
}

/// One definition-to-use dependency edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dependency {
    pub definition: usize,
    pub use_index: usize,
    pub key: RegisterKey,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataFlow {
    pub definitions: Vec<DefSite>,
    pub uses: Vec<UseSite>,
}

impl DataFlow {
    /// Expand each use's reaching definitions into explicit dependency edges.
    pub fn dependencies(&self) -> Vec<Dependency> {
        let mut out = Vec::new();
        for (use_index, site) in self.uses.iter().enumerate() {
            for &definition in &site.reaching_definitions {
                out.push(Dependency {
                    definition,
                    use_index,
                    key: site.key,
                });
            }
        }
        out
    }

    pub fn definitions_for(&self, key: RegisterKey) -> impl Iterator<Item = usize> + '_ {
        self.definitions
            .iter()
            .enumerate()
            .filter(move |(_, def)| def.key == key)
            .map(|(index, _)| index)
    }

    pub fn uses_for(&self, key: RegisterKey) -> impl Iterator<Item = &UseSite> {
        self.uses.iter().filter(move |site| site.key == key)
    }
}

#[derive(Clone, Debug, Default)]
struct InstructionFacts {
    uses: Vec<(RegisterKey, Register)>,
    defs: Vec<(RegisterKey, usize)>,
}

type RegState = BTreeMap<RegisterKey, BTreeSet<usize>>;

fn transfer_block(facts: &[InstructionFacts], range: Range<usize>, mut state: RegState) -> RegState {
    for index in range {
        for (key, def_id) in &facts[index].defs {
            let mut set = BTreeSet::new();
            set.insert(*def_id);
            state.insert(*key, set);
        }
    }
    state
}

fn merge_state(into: &mut RegState, from: &RegState) {
    for (key, definitions) in from {
        into.entry(*key).or_default().extend(definitions.iter().copied());
    }
}

/// Derive register def-use chains with CFG-aware reaching definitions.
///
/// The forwarded values are canonical register keys, so partial-register
/// aliases conservatively share definitions.
pub fn analyze_dataflow(instructions: &[Instruction]) -> DataFlow {
    let cfg = build_cfg(instructions);
    analyze_dataflow_with_cfg(instructions, &cfg)
}

/// Derive reaching definitions using a prebuilt CFG for the same instruction
/// slice.
pub fn analyze_dataflow_with_cfg(instructions: &[Instruction], cfg: &Cfg) -> DataFlow {
    let mut definitions = Vec::new();
    let mut facts: Vec<InstructionFacts> = Vec::with_capacity(instructions.len());

    for (instruction_index, instruction) in instructions.iter().enumerate() {
        let effects = analyze_instruction(instruction);
        let mut sees = BTreeSet::new();
        let mut uses = Vec::new();
        for register in effects
            .registers
            .reads
            .iter()
            .chain(effects.registers.read_writes.iter())
        {
            let key = RegisterKey::from_register(register);
            if sees.insert(key) {
                uses.push((key, register.clone()));
            }
        }

        let mut writes = BTreeSet::new();
        let mut defs = Vec::new();
        for register in effects
            .registers
            .writes
            .iter()
            .chain(effects.registers.read_writes.iter())
        {
            let key = RegisterKey::from_register(register);
            if !writes.insert(key) {
                continue;
            }
            let def_id = definitions.len();
            definitions.push(DefSite {
                instruction: instruction_index,
                register: register.clone(),
                key,
                overwritten: Vec::new(),
            });
            defs.push((key, def_id));
        }

        facts.push(InstructionFacts { uses, defs });
    }

    let block_count = cfg.blocks.len();
    let mut in_states: Vec<RegState> = vec![BTreeMap::new(); block_count];
    let mut out_states: Vec<RegState> = vec![BTreeMap::new(); block_count];

    loop {
        let mut changed = false;
        for block in &cfg.blocks {
            let mut new_in = RegState::new();
            for &predecessor in &block.predecessors {
                merge_state(&mut new_in, &out_states[predecessor]);
            }
            let new_out = transfer_block(&facts, block.instructions.clone(), new_in.clone());
            if new_in != in_states[block.id] || new_out != out_states[block.id] {
                in_states[block.id] = new_in;
                out_states[block.id] = new_out;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut uses_out = Vec::new();
    for (block_id, block) in cfg.blocks.iter().enumerate() {
        let mut state = in_states[block_id].clone();
        for index in block.instructions.clone() {
            for (key, register) in &facts[index].uses {
                let reaching_definitions = state
                    .get(key)
                    .map_or_else(Vec::new, |defs| defs.iter().copied().collect());
                uses_out.push(UseSite {
                    instruction: index,
                    register: register.clone(),
                    key: *key,
                    reaching_definitions,
                });
            }
            for (key, def_id) in &facts[index].defs {
                definitions[*def_id].overwritten = state
                    .get(key)
                    .map_or_else(Vec::new, |defs| defs.iter().copied().collect());
                let mut set = BTreeSet::new();
                set.insert(*def_id);
                state.insert(*key, set);
            }
        }
    }

    DataFlow {
        definitions,
        uses: uses_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inst_model::{
        Address, Condition, ControlFlow, Instruction, InstructionSet, Operand, OperandAccess,
        OperandEntry, Register, RegisterClass, Target,
    };

    fn reg(index: u16, width: u16) -> Register {
        Register::new(InstructionSet::X86_64, RegisterClass::GeneralPurpose, index, width)
    }

    fn insn(address: u64, mnemonic: &str) -> Instruction {
        Instruction::new(Address::Virtual(address), 2, InstructionSet::X86_64, mnemonic, 0)
    }

    fn role(insn: Instruction, register: Register, access: OperandAccess) -> Instruction {
        insn.with_operand(OperandEntry::explicit(Operand::Register(register), access))
    }

    #[test]
    fn linear_reaching_definitions_chain_register_values() {
        let rax = reg(0, 64);
        let rbx = reg(3, 64);
        let rcx = reg(1, 64);

        let instructions = vec![
            role(insn(0x1000, "mov"), rax.clone(), OperandAccess::WRITE),
            {
                let mut i = role(insn(0x1002, "add"), rax.clone(), OperandAccess::READ_WRITE);
                i.operands.push(OperandEntry::explicit(
                    Operand::Register(rbx),
                    OperandAccess::READ,
                ));
                i
            },
            {
                let mut i = role(insn(0x1004, "mov"), rcx, OperandAccess::WRITE);
                i.operands.push(OperandEntry::explicit(
                    Operand::Register(rax.clone()),
                    OperandAccess::READ,
                ));
                i
            },
        ];
        let flow = analyze_dataflow(&instructions);

        assert_eq!(flow.definitions.len(), 3);
        assert_eq!(flow.definitions[0].instruction, 0);
        assert_eq!(flow.definitions[1].instruction, 1);
        let rax_key = RegisterKey::from_register(&rax);
        let rax_uses: Vec<(usize, Vec<usize>)> = flow
            .uses
            .iter()
            .filter(|site| site.key == rax_key)
            .map(|site| (site.instruction, site.reaching_definitions.clone()))
            .collect();
        assert_eq!(rax_uses, vec![(1, vec![0]), (2, vec![1])]);
        let deps = flow.dependencies();
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].definition, 0);
        assert_eq!(deps[1].definition, 1);
    }

    #[test]
    fn partial_register_alias_shares_canonical_definitions() {
        let rax = reg(0, 64);
        let al = Register::new(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 0, 8)
            .partial(0, 8, 0);
        let eax = Register::new(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 0, 32)
            .partial(0, 32, 0);

        let instructions = vec![
            role(insn(0x1000, "mov"), rax, OperandAccess::WRITE),
            role(insn(0x1002, "mov"), al, OperandAccess::WRITE),
            {
                let mut i = insn(0x1004, "mov");
                i.operands.push(OperandEntry::explicit(
                    Operand::Register(eax),
                    OperandAccess::READ,
                ));
                i
            },
        ];
        let flow = analyze_dataflow(&instructions);
        assert_eq!(flow.definitions.len(), 2);
        assert_eq!(flow.uses.len(), 1);
        assert_eq!(flow.uses[0].reaching_definitions, vec![1]);
        assert_eq!(flow.definitions[0].key, flow.definitions[1].key);
    }

    #[test]
    fn branch_merge_reaches_use_with_definitions_from_both_paths() {
        let rax = reg(0, 64);

        let mut branch = insn(0x1002, "jz").with_control_flow(ControlFlow::Branch {
            target: Target::Direct(Address::Virtual(0x1006)),
            condition: Condition::Conditional,
        });
        // Keep the branch itself from consuming rax.
        branch.operands.clear();

        let instructions = vec![
            role(insn(0x1000, "mov"), rax.clone(), OperandAccess::WRITE),
            branch,
            role(insn(0x1004, "mov"), rax.clone(), OperandAccess::WRITE),
            role(insn(0x1006, "add"), rax.clone(), OperandAccess::READ_WRITE),
        ];
        let flow = analyze_dataflow(&instructions);
        let add_use = flow
            .uses
            .iter()
            .find(|site| site.instruction == 3)
            .expect("add uses rax");
        assert_eq!(add_use.reaching_definitions, vec![0, 1]);
        // The redefinition inside the branch overwrites the initial value on
        // that path only.
        let inner_def = flow
            .definitions
            .iter()
            .position(|def| def.instruction == 2)
            .expect("branch body defines rax");
        assert_eq!(flow.definitions[inner_def].overwritten, vec![0]);
        assert!(flow.definitions[0].overwritten.is_empty());
    }

    #[test]
    fn overwritten_definitions_are_recorded_for_partial_aliases() {
        let rax = reg(0, 64);
        let eax = Register::new(InstructionSet::X86_64, RegisterClass::GeneralPurpose, 0, 32)
            .partial(0, 32, 0);
        let instructions = vec![
            role(insn(0x1000, "mov"), rax, OperandAccess::WRITE),
            role(insn(0x1002, "mov"), eax, OperandAccess::WRITE),
        ];
        let flow = analyze_dataflow(&instructions);
        assert_eq!(flow.definitions.len(), 2);
        assert_eq!(flow.definitions[1].overwritten, vec![0]);
    }
}
