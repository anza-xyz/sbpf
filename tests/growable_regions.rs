use solana_sbpf::{
    aligned_memory::AlignedMemory,
    assembler::assemble,
    ebpf,
    error::ProgramResult,
    memory_region::MemoryRegion,
    program::BuiltinProgram,
    static_analysis::Analysis,
    test_interpreter_and_jit, test_interpreter_and_jit_asm,
    test_utils::{
        compare_register_trace, create_memory_mapping, ExecutionOutcome, TestContextObject,
        NO_INPUT,
    },
    verifier::RequisiteVerifier,
    vm::{CallFrame, Config, ContextObject, EbpfVm},
};
use std::sync::Arc;

const PAGE: usize = 4096;

#[test]
fn test_growable_regions_commit_what_a_program_accesses() {
    let source = format!(
        "
        stdw [r10-8], 1
        mov32 r1, {}
        lsh64 r1, 32
        stdw [r1+{}], 1
        mov r0, 0
        exit",
        ebpf::MM_HEAP_START >> 32,
        2 * PAGE
    );
    test_interpreter_and_jit_asm!(
        source.as_str(),
        NO_INPUT,
        TestContextObject::new(6),
        ProgramResult::Ok(0),
        run => |executable, context_object, input, mode| {
            let mut stack = AlignedMemory::zero_filled(executable.get_config().stack_size());
            let mut heap = AlignedMemory::zero_filled(4 * PAGE);
            context_object.memory_mapping =
                create_memory_mapping(executable, &mut stack, &mut heap, vec![input], None).unwrap();
            for region in context_object.memory_mapping.get_regions_mut() {
                let vm_addr = region.vm_addr_range().start;
                if vm_addr == ebpf::MM_STACK_START || vm_addr == ebpf::MM_HEAP_START {
                    *region = MemoryRegion::new_growable(region.host_buffer(), vm_addr);
                }
            }
            context_object.memory_mapping.initialize().unwrap();
            let mut vm = EbpfVm::new(
                executable.get_loader().clone(),
                executable.get_sbpf_version(),
                context_object,
                stack.len(),
            );
            let mut call_frames = vec![CallFrame::default(); executable.get_config().max_call_depth];
            let remaining = vm.context().remaining;
            let (instruction_count, result) = vm.execute_program(executable, mode, &mut call_frames);
            let mapping = &vm.context().memory_mapping;
            for (vm_addr, buffer, expected) in [
                (ebpf::MM_STACK_START, stack.as_slice(), PAGE),
                (ebpf::MM_HEAP_START, heap.as_slice(), 3 * PAGE),
            ] {
                let committed_len = mapping.committed_len(vm_addr).unwrap();
                assert_eq!(committed_len, expected);
                assert!(buffer[committed_len..].iter().all(|&byte| byte == 0));
            }
            vm.context().remaining = remaining;
            ExecutionOutcome {
                instruction_count,
                result,
                final_pc: vm.registers[11],
                register_trace: vm.register_trace.clone(),
                due_insn_count: vm.due_insn_count,
            }
        }
    );
}
