#![allow(dead_code)]

use std::mem::size_of;

use arbitrary::{Arbitrary, Unstructured};

use solana_sbpf::{
    ebpf,
    memory_region::MemoryRegion,
    program::{BuiltinFunctionDefinition, BuiltinProgram, SBPFVersion},
    test_syscalls::{SyscallGatherBytes, SyscallMemFrob},
    test_utils::TestContextObject,
    vm::Config,
};

const SYSCALLS: [&str; 2] = ["bpf_gather_bytes", "bpf_mem_frob"];

pub fn loader_with_syscalls(config: Config) -> BuiltinProgram<TestContextObject> {
    let mut loader = BuiltinProgram::new_loader(config);
    SyscallGatherBytes::register(&mut loader, SYSCALLS[0]).unwrap();
    SyscallMemFrob::register(&mut loader, SYSCALLS[1]).unwrap();
    loader
}

/// Maps `imm` to a registered syscall key most of the time, and leaves it unresolved otherwise
pub fn syscall_key(imm: i32) -> i64 {
    SYSCALLS
        .get(imm as u8 as usize % (SYSCALLS.len() + 1))
        .map_or(imm as i64, |name| {
            ebpf::hash_symbol_name(name.as_bytes()) as i64
        })
}

#[derive(Arbitrary, Clone, Debug, PartialEq)]
pub struct InputRegion {
    gap: u16,
    writable: bool,
    data: Vec<u8>,
}

/// Maps the inputs one after another from `MM_INPUT_START`, each in its own slot when the version
/// requires aligned regions there, and otherwise `gap` bytes after the previous one
pub fn map_input_regions(
    inputs: &mut [InputRegion],
    sbpf_version: SBPFVersion,
) -> Vec<MemoryRegion> {
    let aligned = sbpf_version.aligned_memory_regions() as u64 > ebpf::MM_INPUT_START >> 32;
    let mut vm_addr = ebpf::MM_INPUT_START;
    inputs
        .iter_mut()
        .filter(|input| !input.data.is_empty())
        .enumerate()
        .map(|(index, input)| {
            if index > 0 {
                vm_addr = if aligned {
                    ((vm_addr >> 32) + 1) << 32
                } else {
                    vm_addr + u64::from(input.gap)
                };
            }
            let mut region = MemoryRegion::new(&raw mut input.data[..], vm_addr);
            if !input.writable {
                region.make_immutable();
            }
            vm_addr += input.data.len() as u64;
            region
        })
        .collect()
}

#[derive(Debug)]
pub struct ConfigTemplate {
    max_call_depth: usize,
    instruction_meter_checkpoint_distance: usize,
    noop_instruction_rate: u32,
    enable_symbol_and_section_labels: bool,
    sanitize_user_provided_values: bool,
    pub sbpf_version: SBPFVersion,
}

impl<'a> Arbitrary<'a> for ConfigTemplate {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let bools = u16::arbitrary(u)?;
        // This is how the arbitrary crate quickly generates an enum variant
        let variant = (u64::from(u32::arbitrary(u)?) * 5) >> 32;
        let sbpf_version = match variant {
            0 => SBPFVersion::V0,
            1 => SBPFVersion::V1,
            2 => SBPFVersion::V2,
            3 => SBPFVersion::V3,
            4 => SBPFVersion::V4,
            5 => SBPFVersion::Reserved,
            _ => unreachable!(),
        };
        Ok(ConfigTemplate {
            max_call_depth: usize::from(u8::arbitrary(u)?) + 1, // larger is unreasonable + must be non-zero
            instruction_meter_checkpoint_distance: usize::from(u16::arbitrary(u)?), // larger is unreasonable
            noop_instruction_rate: u32::from(u16::arbitrary(u)?),
            enable_symbol_and_section_labels: bools & (1 << 1) != 0,
            sanitize_user_provided_values: bools & (1 << 3) != 0,
            sbpf_version,
        })
    }

    fn size_hint(_: usize) -> (usize, Option<usize>) {
        (
            size_of::<u8>() + size_of::<u16>() + size_of::<f64>() + size_of::<u16>(),
            None,
        )
    }
}

impl From<ConfigTemplate> for Config {
    fn from(template: ConfigTemplate) -> Self {
        let ConfigTemplate {
            max_call_depth,
            instruction_meter_checkpoint_distance,
            noop_instruction_rate,
            enable_symbol_and_section_labels,
            sanitize_user_provided_values,
            sbpf_version: _,
        } = template;
        Config {
            max_call_depth,
            instruction_meter_checkpoint_distance,
            enable_symbol_and_section_labels,
            noop_instruction_rate,
            sanitize_user_provided_values,
            ..Default::default()
        }
    }
}
