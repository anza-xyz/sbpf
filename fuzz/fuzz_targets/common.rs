use std::mem::size_of;

use arbitrary::{Arbitrary, Unstructured};

use solana_sbpf::{
    aligned_memory::AlignedMemory,
    ebpf,
    elf::Executable,
    memory_region::{HostBuffer, MemoryRegion},
    program::SBPFVersion,
    test_utils::{create_memory_mapping, TestContextObject},
    vm::{CallFrame, Config, EbpfVm, ExecutionMode},
};

#[derive(Debug)]
pub struct ConfigTemplate {
    max_call_depth: usize,
    instruction_meter_checkpoint_distance: usize,
    noop_instruction_rate: u32,
    enable_symbol_and_section_labels: bool,
    sanitize_user_provided_values: bool,
    pub sbpf_version: SBPFVersion,
    aligned_memory_mapping: bool,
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
            aligned_memory_mapping: bools & (1 << 10) != 0,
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
            sbpf_version,
            aligned_memory_mapping,
        } = template;
        Config {
            max_call_depth,
            instruction_meter_checkpoint_distance,
            enable_symbol_and_section_labels,
            noop_instruction_rate,
            sanitize_user_provided_values,
            aligned_memory_mapping: sbpf_version > SBPFVersion::V3 || aligned_memory_mapping,
            ..Default::default()
        }
    }
}

#[allow(dead_code)]
pub fn assert_growable_matches_fixed(
    executable: &Executable<TestContextObject>,
    input: &[u8],
    mut mode: ExecutionMode,
) {
    let mut execute = |new_region: fn(HostBuffer, u64) -> MemoryRegion| {
        let mut input = input.to_vec();
        let mut stack = AlignedMemory::zero_filled(executable.get_config().stack_size());
        let mut heap = AlignedMemory::zero_filled(4096);
        let mut context_object = TestContextObject::new(1 << 16);
        let input_region = MemoryRegion::new(&raw mut input[..], ebpf::MM_INPUT_START);
        let mapping = &mut context_object.memory_mapping;
        *mapping =
            create_memory_mapping(executable, &mut stack, &mut heap, vec![input_region], None)
                .unwrap();
        for region in mapping.get_regions_mut() {
            let vm_addr = region.vm_addr_range().start;
            if vm_addr == ebpf::MM_STACK_START || vm_addr == ebpf::MM_HEAP_START {
                *region = new_region(region.host_buffer(), vm_addr);
            }
        }
        mapping.initialize().unwrap();
        let mut vm = EbpfVm::new(
            executable.get_loader().clone(),
            executable.get_sbpf_version(),
            &mut context_object,
            stack.len(),
        );
        vm.registers[1] = ebpf::MM_INPUT_START;
        let mut call_frames = match mode {
            ExecutionMode::Jit => vec![],
            _ => vec![CallFrame::default(); executable.get_config().max_call_depth],
        };
        let (instruction_count, result) =
            vm.execute_program(executable, &mut mode, &mut call_frames);
        let mapping = &vm.context().memory_mapping;
        for (vm_addr, buffer) in [
            (ebpf::MM_STACK_START, stack.as_slice()),
            (ebpf::MM_HEAP_START, heap.as_slice()),
        ] {
            let committed_len = mapping.committed_len(vm_addr).unwrap();
            assert!(buffer[committed_len..].iter().all(|&byte| byte == 0));
        }
        (
            format!("{result:?}"),
            instruction_count,
            input,
            stack.as_slice().to_vec(),
            heap.as_slice().to_vec(),
        )
    };
    assert_eq!(
        execute(MemoryRegion::new_growable),
        execute(MemoryRegion::new)
    );
}
