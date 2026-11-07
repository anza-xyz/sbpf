// Converted from the tests for uBPF <https://github.com/iovisor/ubpf>
// Copyright 2015 Big Switch Networks, Inc
// Copyright 2016 6WIND S.A. <quentin.monnet@6wind.com>
//
// Licensed under the Apache License, Version 2.0 <http://www.apache.org/licenses/LICENSE-2.0> or
// the MIT license <http://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! This module contains helpers for testing and benchmarking.

#![allow(dead_code)]

use crate::{
    aligned_memory::AlignedMemory,
    ebpf::{self, HOST_ALIGN},
    elf::Executable,
    error::{EbpfError, ProgramResult},
    memory_region::{AccessType, MemoryMapping, MemoryRegion},
    program::SBPFVersion,
    static_analysis::RegisterTraceEntry,
    vm::{CallFrame, Config, ContextObject, ExecutionMode},
};
use std::fmt;

/// Callback for `ContextObject::handle_access_violation`.
pub type TestAccessViolationHandler =
    Box<dyn FnMut(&mut TestContextObject, &mut MemoryRegion, u64, AccessType, u64, u64)>;

/// Simple instruction meter for testing
pub struct TestContextObject {
    /// Maximal amount of instructions which still can be executed
    pub remaining: u64,
    /// The memory mapping
    pub memory_mapping: Box<MemoryMapping>,
    /// Invoked by [`ContextObject::handle_access_violation`], if set.
    pub access_violation_handler: Option<TestAccessViolationHandler>,
}

impl fmt::Debug for TestContextObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestContextObject")
            .field("remaining", &self.remaining)
            .field("memory_mapping", &self.memory_mapping)
            .finish_non_exhaustive()
    }
}

impl Default for TestContextObject {
    fn default() -> Self {
        Self {
            remaining: 0,
            memory_mapping: MemoryMapping::new(0, &Config::default(), SBPFVersion::Reserved),
            access_violation_handler: None,
        }
    }
}

impl ContextObject for TestContextObject {
    fn consume(&mut self, amount: u64) {
        self.remaining = self.remaining.saturating_sub(amount);
    }

    fn get_remaining(&self) -> u64 {
        self.remaining
    }

    fn active_mapping(&mut self) -> &mut MemoryMapping {
        &mut self.memory_mapping
    }

    fn handle_access_violation(
        &mut self,
        region: &mut MemoryRegion,
        region_max_len: u64,
        access_type: AccessType,
        vm_addr: u64,
        len: u64,
    ) {
        let Some(mut handler) = self.access_violation_handler.take() else {
            return;
        };
        handler(self, region, region_max_len, access_type, vm_addr, len);
        self.access_violation_handler = Some(handler);
    }
}

impl TestContextObject {
    /// Initialize with instruction meter
    pub fn new(remaining: u64) -> Self {
        TestContextObject {
            remaining,
            ..Default::default()
        }
    }
}

/// Compares an interpreter trace and a JIT trace.
///
/// The log of the JIT can be longer because it only validates the instruction meter at branches.
pub fn compare_register_trace(
    interpreter: &[RegisterTraceEntry],
    mut jit: &[RegisterTraceEntry],
) -> bool {
    if jit.len() > interpreter.len() {
        jit = &jit[0..interpreter.len()];
    }
    interpreter == jit
}

/// Convenience value to pass to the `test_interpreter_and_jit*` macros to indicate no input.
pub const NO_INPUT: *const [u8] = std::ptr::slice_from_raw_parts(std::ptr::dangling(), 0);

// Assembly code and data for tcp_sack testcases.

/// Test program which analyzes a network packet
pub const PROG_TCP_PORT_80: &str = "
    add64 r10, 0
    ldxb r2, [r1+0xc]
    ldxb r3, [r1+0xd]
    lsh64 r3, 0x8
    or64 r3, r2
    mov64 r0, 0x0
    jne r3, 0x8, +0xc
    ldxb r2, [r1+0x17]
    jne r2, 0x6, +0xa
    ldxb r2, [r1+0xe]
    add64 r1, 0xe
    and64 r2, 0xf
    lsh64 r2, 0x2
    add64 r1, r2
    ldxh r2, [r1+0x2]
    jeq r2, 0x5000, +0x2
    ldxh r1, [r1+0x0]
    jne r1, 0x5000, +0x1
    mov64 r0, 0x1
    exit";

/// Test program which analyzes a network packet
pub const TCP_SACK_ASM: &str = "
    add64 r10, 0
    ldxb r2, [r1+12]
    ldxb r3, [r1+13]
    lsh r3, 0x8
    or r3, r2
    mov r0, 0x0
    jne r3, 0x8, +37
    ldxb r2, [r1+23]
    jne r2, 0x6, +35
    ldxb r2, [r1+14]
    add r1, 0xe
    and r2, 0xf
    lsh r2, 0x2
    add r1, r2
    mov r0, 0x0
    ldxh r4, [r1+12]
    add r1, 0x14
    rsh r4, 0x2
    and r4, 0x3c
    mov r2, r4
    add r2, -20
    mov r5, 0x15
    mov r3, 0x0
    jgt r5, r4, +20
    mov r5, r3
    lsh r5, 0x20
    arsh r5, 0x20
    mov r4, r1
    add r4, r5
    ldxb r5, [r4]
    jeq r5, 0x1, +4
    jeq r5, 0x0, +12
    mov r6, r3
    jeq r5, 0x5, +9
    ja +2
    add r3, 0x1
    mov r6, r3
    ldxb r3, [r4+1]
    add r3, r6
    lsh r3, 0x20
    arsh r3, 0x20
    jsgt r2, r3, -18
    ja +1
    mov r0, 0x1
    exit";

/// Test program which analyzes a network packet
pub static TCP_SACK_BIN: [u8; 360] = [
    0x47, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x71, 0x12, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x71, 0x13, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x67, 0x03, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, //
    0x4f, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x55, 0x03, 0x25, 0x00, 0x08, 0x00, 0x00, 0x00, //
    0x71, 0x12, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x55, 0x02, 0x23, 0x00, 0x06, 0x00, 0x00, 0x00, //
    0x71, 0x12, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x07, 0x01, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00, //
    0x57, 0x02, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, //
    0x67, 0x02, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, //
    0x0f, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x69, 0x14, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x07, 0x01, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, //
    0x77, 0x04, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, //
    0x57, 0x04, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, //
    0xbf, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x07, 0x02, 0x00, 0x00, 0xec, 0xff, 0xff, 0xff, //
    0xb7, 0x05, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, //
    0xb7, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x2d, 0x45, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0xbf, 0x35, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x67, 0x05, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, //
    0xc7, 0x05, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, //
    0xbf, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x0f, 0x54, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x71, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x15, 0x05, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, //
    0x15, 0x05, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0xbf, 0x36, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x15, 0x05, 0x09, 0x00, 0x05, 0x00, 0x00, 0x00, //
    0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x07, 0x03, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, //
    0xbf, 0x36, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x71, 0x43, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x0f, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0x67, 0x03, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, //
    0xc7, 0x03, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, //
    0x6d, 0x32, 0xee, 0xff, 0x00, 0x00, 0x00, 0x00, //
    0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, //
    0xb7, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, //
    0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
];

/// Test program which analyzes a network packet
pub static TCP_SACK_MATCH: [u8; 78] = [
    0x00, 0x26, 0x62, 0x2f, 0x47, 0x87, 0x00, 0x1d, //
    0x60, 0xb3, 0x01, 0x84, 0x08, 0x00, 0x45, 0x00, //
    0x00, 0x40, 0xa8, 0xde, 0x40, 0x00, 0x40, 0x06, //
    0x9d, 0x58, 0xc0, 0xa8, 0x01, 0x03, 0x3f, 0x74, //
    0xf3, 0x61, 0xe5, 0xc0, 0x00, 0x50, 0xe5, 0x94, //
    0x3f, 0x77, 0xa3, 0xc4, 0xc4, 0x80, 0xb0, 0x10, //
    0x01, 0x3e, 0x34, 0xb6, 0x00, 0x00, 0x01, 0x01, //
    0x08, 0x0a, 0x00, 0x17, 0x95, 0x6f, 0x8d, 0x9d, //
    0x9e, 0x27, 0x01, 0x01, 0x05, 0x0a, 0xa3, 0xc4, //
    0xca, 0x28, 0xa3, 0xc4, 0xcf, 0xd0, //
];

/// Test program which analyzes a network packet
pub static TCP_SACK_NOMATCH: [u8; 66] = [
    0x00, 0x26, 0x62, 0x2f, 0x47, 0x87, 0x00, 0x1d, //
    0x60, 0xb3, 0x01, 0x84, 0x08, 0x00, 0x45, 0x00, //
    0x00, 0x40, 0xa8, 0xde, 0x40, 0x00, 0x40, 0x06, //
    0x9d, 0x58, 0xc0, 0xa8, 0x01, 0x03, 0x3f, 0x74, //
    0xf3, 0x61, 0xe5, 0xc0, 0x00, 0x50, 0xe5, 0x94, //
    0x3f, 0x77, 0xa3, 0xc4, 0xc4, 0x80, 0x80, 0x10, //
    0x01, 0x3e, 0x34, 0xb6, 0x00, 0x00, 0x01, 0x01, //
    0x08, 0x0a, 0x00, 0x17, 0x95, 0x6f, 0x8d, 0x9d, //
    0x9e, 0x27, //
];

/// Data for [`test_interpreter_and_jit!`] to compare between modes.
pub struct ExecutionOutcome {
    /// The instruction count returned by [`EbpfVm::execute_program`].
    pub instruction_count: u64,
    /// The result returned by [`EbpfVm::execute_program`].
    pub result: ProgramResult,
    /// The last program counter (`r11`).
    pub final_pc: u64,
    /// [`EbpfVm::register_trace`]
    pub register_trace: Vec<RegisterTraceEntry>,
    /// [`EbpfVm::due_insn_count`] after the execution.
    pub due_insn_count: u64,
}

/// Create a VM and execute the `executable`.
///
/// This is what the macros do by default. The `run` “closure” of the macros may replace it.
pub fn run_program(
    executable: &Executable<TestContextObject>,
    context_object: &mut TestContextObject,
    additional_regions: Vec<MemoryRegion>,
    mode: &mut ExecutionMode,
) -> ExecutionOutcome {
    let mut call_frames = vec![CallFrame::default(); executable.get_config().max_call_depth];
    crate::create_vm!(
        vm,
        executable,
        context_object,
        stack,
        heap,
        additional_regions
    );
    let (instruction_count, result) = vm.execute_program(executable, mode, &mut call_frames);
    ExecutionOutcome {
        instruction_count,
        result,
        final_pc: vm.registers[11],
        register_trace: vm.register_trace.clone(),
        due_insn_count: vm.due_insn_count,
    }
}

/// [`run_program`] with the `input` region mapped.
pub fn run_program_with_input(
    executable: &Executable<TestContextObject>,
    context_object: &mut TestContextObject,
    input: MemoryRegion,
    mode: &mut ExecutionMode,
) -> ExecutionOutcome {
    run_program(executable, context_object, vec![input], mode)
}

/// Creates a mock-up MemoryMapping
pub fn create_memory_mapping<'a, C: ContextObject>(
    executable: &'a Executable<C>,
    stack: &'a mut AlignedMemory<{ HOST_ALIGN }>,
    heap: &'a mut AlignedMemory<{ HOST_ALIGN }>,
    additional_regions: Vec<MemoryRegion>,
) -> Result<Box<MemoryMapping>, EbpfError> {
    let config = executable.get_config();
    let sbpf_version = executable.get_sbpf_version();

    let [rodata_region, bytecode_region] = executable.get_ro_regions();
    let mut regions = vec![
        rodata_region,
        bytecode_region,
        MemoryRegion::new(&raw mut *stack.as_slice_mut(), ebpf::MM_STACK_START),
        MemoryRegion::new(&raw mut *heap.as_slice_mut(), ebpf::MM_HEAP_START),
    ];
    regions.extend(additional_regions);
    let slot_bits = config.aligned_region_size.trailing_zeros();
    let mut used = vec![false; sbpf_version.aligned_memory_regions()];
    for region in &regions {
        let slot = region.vm_addr_range().start.wrapping_shr(slot_bits);
        if slot < used.len() as u64 {
            used[slot as usize] = true;
        }
    }
    for (slot, _) in used.iter().enumerate().filter(|(_, used)| !**used) {
        regions.push(MemoryRegion::new_empty(
            (slot as u64).wrapping_shl(slot_bits),
        ));
    }

    unsafe { MemoryMapping::from_regions(regions, config, sbpf_version) }
}

/// Creates a mock-up EbpfVm
#[macro_export]
macro_rules! create_vm {
    ($vm_name:ident, $verified_executable:expr, $context_object:expr, $stack:ident, $heap:ident, $additional_regions:expr) => {
        let mut $stack = $crate::aligned_memory::AlignedMemory::zero_filled(
            $verified_executable.get_config().stack_size(),
        );
        let mut $heap = $crate::aligned_memory::AlignedMemory::with_capacity(0);
        let stack_len = $stack.len();
        $context_object.memory_mapping = $crate::test_utils::create_memory_mapping(
            $verified_executable,
            &mut $stack,
            &mut $heap,
            $additional_regions,
        )
        .unwrap();

        let mut $vm_name = $crate::vm::EbpfVm::new(
            $verified_executable.get_loader().clone(),
            $verified_executable.get_sbpf_version(),
            $context_object,
            stack_len,
        );
        $vm_name.registers[1] = $crate::ebpf::MM_INPUT_START;
    };
}

/// Assert that a StableResult is Err
#[macro_export]
macro_rules! assert_error {
    ($result:expr, $($error:expr),+) => {
        assert!(format!("{:?}", $result).contains(&format!($($error),+)));
    }
}

/// Run and compare the interpreter vs JIT (with an Executable)
///
/// By default each execution creates a VM with the `mem` mapped as the input, and executes the
/// program in it, see [`run_program_with_input`].
///
/// The optional trailing `run => |executable, context_object, input, mode| body` replaces that.
/// This is not an actual closure: the macro matches out the names and splices `body` in once per
/// execution mode, so the body is free to use the macros and borrows from its surroundings. The
/// names are bound to the executable, the context object, the input region (mapping the `mem` for
/// the execution mode at hand) and the [`ExecutionMode`] to execute in. The body evaluates to what
/// is to be compared between the modes, an [`ExecutionOutcome`].
#[macro_export]
macro_rules! test_interpreter_and_jit {
    (override_budget => $override_budget:expr, $executable:expr, $mem:expr, $context_object:expr $(,)?) => {{
        test_interpreter_and_jit!(
            override_budget => $override_budget,
            $executable,
            $mem,
            $context_object,
            run => |executable, context_object, input, mode| {
                $crate::test_utils::run_program_with_input(executable, context_object, input, mode)
            }
        )
    }};
    (override_budget => $override_budget:expr, $executable:expr, $mem:expr, $context_object:expr, run => |$exe:ident, $ctx:ident, $input:pat_param, $mode:ident| $run:expr $(,)?) => {{
        let expected_instruction_count = $context_object.get_remaining();
        #[allow(unused_mut)]
        let mut context_object = $context_object;
        if $override_budget {
            const INSTRUCTION_METER_BUDGET: u64 = 1024;
            context_object.remaining = INSTRUCTION_METER_BUDGET;
        }
        let original_budget = context_object.remaining;
        $executable.verify::<RequisiteVerifier>().unwrap();
        let host_buffer = $crate::memory_region::HostMemoryObject::host($mem);
        let original_input_mem = unsafe { Vec::from(host_buffer.ptr().as_ref().unwrap()) };
        let $crate::test_utils::ExecutionOutcome {
            instruction_count: instruction_count_interpreter,
            result: result_interpreter,
            final_pc: interpreter_final_pc,
            register_trace: _trace_interpreter,
            due_insn_count: due_insn_count_interpreter,
        } = {
            let $exe = &$executable;
            let $ctx = &mut context_object;
            let $input = MemoryRegion::new(host_buffer, ebpf::MM_INPUT_START);
            let $mode = &mut $crate::vm::ExecutionMode::Interpreted;
            $run
        };
        // Once the budget runs out, the modes may disagree about how many of the stores preceding
        // the exhaustion reached memory, so the input memory is only compared otherwise.
        let compare_input_mem = !matches!(
            result_interpreter,
            $crate::error::ProgramResult::Err($crate::error::EbpfError::ExceededMaxInstructions)
        );
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        for parrot in cfg_select! {
            all(feature = "jit", not(target_os = "windows"), target_arch = "x86_64") => { [false, true] }
            _ => { [true] }
        } {
            let mode_name = if parrot { "parrot jit" } else { "jit" };
            context_object.remaining = original_budget;
            let mut jit_input_mem = original_input_mem.clone();
            let compilation_result = if parrot {
                $executable.parrot_compile()
            } else {
                cfg_select! {
                    all(feature = "jit", not(target_os = "windows"), target_arch = "x86_64") => {
                        $executable.jit_compile()
                    }
                    _ => { unreachable!() }
                }
            };
            use $crate::memory_region::HostBuffer;
            let mem = match host_buffer {
                HostBuffer::Immutable(_) => HostBuffer::Immutable(&raw const jit_input_mem[..]),
                HostBuffer::Mutable(_) => HostBuffer::Mutable(&raw mut jit_input_mem[..]),
            };
            match compilation_result {
                Err(_) => panic!("{:?}", compilation_result),
                Ok(()) => {
                    let jit: $crate::test_utils::ExecutionOutcome = {
                        let $exe = &$executable;
                        let $ctx = &mut context_object;
                        let $input = MemoryRegion::new(mem, ebpf::MM_INPUT_START);
                        let $mode = &mut $crate::vm::ExecutionMode::Jit;
                        $run
                    };
                    let (instruction_count_jit, result_jit) = (jit.instruction_count, jit.result);
                    let trace_jit = &jit.register_trace;
                    let mut diverged = false;
                    if format!("{:?}", result_interpreter) != format!("{:?}", result_jit) {
                        println!(
                            "[{mode_name}] Result of interpreter ({:?}) and JIT ({:?}) diverged",
                            result_interpreter, result_jit,
                        );
                        diverged = true;
                    }
                    if instruction_count_interpreter != instruction_count_jit {
                        println!(
                            "[{mode_name}] Instruction meter of interpreter ({:?}) and JIT ({:?}) diverged",
                            instruction_count_interpreter, instruction_count_jit,
                        );
                        diverged = true;
                    }
                    if jit.due_insn_count != due_insn_count_interpreter {
                        println!(
                            "due_insn_count of interpreter ({}) and JIT ({}) diverged",
                            due_insn_count_interpreter, jit.due_insn_count,
                        );
                        diverged = true;
                    }
                    if interpreter_final_pc != jit.final_pc {
                        println!(
                            "[{mode_name}] Final PC of interpreter ({:?}) and JIT ({:?}) result diverged",
                            interpreter_final_pc, jit.final_pc,
                        );
                        diverged = true;
                    }
                    if compare_input_mem {
                        let input_after_interp = unsafe { host_buffer.ptr().as_ref().unwrap() };
                        if input_after_interp != jit_input_mem {
                            println!(
                                "[{mode_name}] input memory buffer is different: interp({:x?}), jit({:x?})",
                                input_after_interp, jit_input_mem,
                            );
                            diverged = true;
                        }
                    }
                    if !compare_register_trace(&_trace_interpreter, trace_jit) {
                        println!("[{mode_name}] register trace diverged");
                        let analysis = Analysis::from_executable(&$executable).unwrap();
                        for trace in [&_trace_interpreter, trace_jit] {
                            print!(
                                "{}",
                                std::fmt::from_fn(|f| analysis.disassemble_register_trace(f, trace)),
                            );
                        }
                        diverged = true;
                    }
                    assert!(!diverged, "[{}] diverged from the interpreter", mode_name);
                }
            }
        }
        {
            use $crate::memory_region::HostBuffer;
            let mode_name = "parrot interpreted";
            context_object.remaining = original_budget;
            let mut parrot_input_mem = original_input_mem.clone();
            let mem = match host_buffer {
                HostBuffer::Immutable(_) => HostBuffer::Immutable(&raw const parrot_input_mem[..]),
                HostBuffer::Mutable(_) => HostBuffer::Mutable(&raw mut parrot_input_mem[..]),
            };
            let parrot: $crate::test_utils::ExecutionOutcome = {
                let $exe = &$executable;
                let $ctx = &mut context_object;
                let $input = MemoryRegion::new(mem, ebpf::MM_INPUT_START);
                let $mode = &mut $crate::vm::ExecutionMode::ParrotInterpreted;
                $run
            };
            let (instruction_count_parrot, result_parrot) = (parrot.instruction_count, parrot.result);
            let mut diverged = false;
            if format!("{:?}", result_interpreter) != format!("{:?}", result_parrot) {
                println!(
                    "[{mode_name}] Result of interpreter ({:?}) and parrot ({:?}) diverged",
                    result_interpreter, result_parrot,
                );
                diverged = true;
            }
            if instruction_count_interpreter != instruction_count_parrot {
                println!(
                    "[{mode_name}] Instruction meter of interpreter ({:?}) and parrot ({:?}) diverged",
                    instruction_count_interpreter, instruction_count_parrot,
                );
                diverged = true;
            }
            if interpreter_final_pc != parrot.final_pc {
                println!(
                    "[{mode_name}] Final PC of interpreter ({:?}) and parrot ({:?}) diverged",
                    interpreter_final_pc, parrot.final_pc,
                );
                diverged = true;
            }
            if compare_input_mem {
                let input_after_interp = unsafe { host_buffer.ptr().as_ref().unwrap() };
                if input_after_interp != parrot_input_mem {
                    println!(
                        "[{mode_name}] input memory buffer is different: interp({:x?}), parrot({:x?})",
                        input_after_interp, parrot_input_mem,
                    );
                    diverged = true;
                }
            }
            if !compare_register_trace(&_trace_interpreter, &parrot.register_trace) {
                println!("[{mode_name}] register trace diverged");
                let analysis = Analysis::from_executable(&$executable).unwrap();
                for trace in [&_trace_interpreter, &parrot.register_trace] {
                    print!(
                        "{}",
                        std::fmt::from_fn(|f| analysis.disassemble_register_trace(f, trace)),
                    );
                }
                diverged = true;
            }
            assert!(!diverged, "[{}] diverged from the interpreter", mode_name);
        }
        assert_eq!(
            instruction_count_interpreter, expected_instruction_count,
            "Instruction meter did not consume expected amount"
        );
        result_interpreter
    }};
    ($executable:expr, $mem:expr, $context_object:expr, $expected_result:expr $(,)?) => {
        test_interpreter_and_jit!(
            $executable,
            $mem,
            $context_object,
            $expected_result,
            run => |executable, context_object, input, mode| {
                $crate::test_utils::run_program_with_input(executable, context_object, input, mode)
            }
        )
    };
    ($executable:expr, $mem:expr, $context_object:expr, $expected_result:expr, run => $($run:tt)+) => {
        let expected_result = $expected_result;
        let result = test_interpreter_and_jit!(
            override_budget => false,
            $executable,
            $mem,
            $context_object,
            run => $($run)+
        );
        assert_eq!(
            format!("{:?}", result), format!("{:?}", expected_result),
            "Unexpected result",
        );
        if !matches!(expected_result, ProgramResult::Err($crate::error::EbpfError::ExceededMaxInstructions)) {
            test_interpreter_and_jit!(
                override_budget => true,
                $executable,
                $mem,
                $context_object,
                run => $($run)+
            );
        }
    };
}

/// Run and compare the interpreter vs JIT (with an assembly program)
///
/// The optional trailing `run => |..| body` is explained in [`test_interpreter_and_jit!`].
#[macro_export]
macro_rules! test_interpreter_and_jit_asm {
    ($source:expr, $config:expr, $mem:expr, $context_object:expr, $expected_result:expr, run => $($run:tt)+) => {
        #[allow(unused_mut)]
        {
            let loader = Arc::new(BuiltinProgram::new_loader($config));
            let mut executable = assemble($source, loader).unwrap();
            test_interpreter_and_jit!(executable, $mem, $context_object, $expected_result, run => $($run)+);
        }
    };
    ($source:expr, $mem:expr, $context_object:expr, $expected_result:expr, run => $($run:tt)+) => {
        test_interpreter_and_jit_asm!(
            $source,
            Config::default(),
            $mem,
            $context_object,
            $expected_result,
            run => $($run)+
        );
    };
    ($source:expr, $config:expr, $mem:expr, $context_object:expr, $expected_result:expr $(,)?) => {
        test_interpreter_and_jit_asm!(
            $source,
            $config,
            $mem,
            $context_object,
            $expected_result,
            run => |executable, context_object, input, mode| { $crate::test_utils::run_program_with_input(executable, context_object, input, mode) }
        );
    };
    ($source:expr, $mem:expr, $context_object:expr, $expected_result:expr $(,)?) => {
        test_interpreter_and_jit_asm!(
            $source,
            Config::default(),
            $mem,
            $context_object,
            $expected_result
        );
    };
}

/// Run and compare the interpreter vs JIT (with syscalls and an assembly program)
///
/// The optional trailing `run => |..| body` is explained in [`test_interpreter_and_jit!`].
#[macro_export]
macro_rules! test_syscall_asm {
    (register, $loader:expr, $syscall_name:expr => $syscall:ty) => {
        let _ = <$syscall as $crate::program::BuiltinFunctionDefinition<_>>::register(&mut $loader, $syscall_name).unwrap();
    };
    ($source:expr, $mem:expr, ($($syscall_name:expr => $syscall:ty),*$(,)?), $context_object:expr, $expected_result:expr, run => $($run:tt)+) => {
        let mut config = Config::default();
        for sbpf_version in [SBPFVersion::V0, SBPFVersion::V3] {
            config.enabled_sbpf_versions = sbpf_version..=sbpf_version;
            let mut loader = BuiltinProgram::new_loader(config.clone());
            $(test_syscall_asm!(register, loader, $syscall_name => $syscall);)*
            let mut executable = assemble($source, Arc::new(loader)).unwrap();
            test_interpreter_and_jit!(executable, $mem, $context_object, $expected_result, run => $($run)+);
        }
    };
    ($source:expr, $mem:expr, ($($syscall_name:expr => $syscall:ty),*$(,)?), $context_object:expr, $expected_result:expr $(,)?) => {
        test_syscall_asm!(
            $source,
            $mem,
            ($($syscall_name => $syscall),*),
            $context_object,
            $expected_result,
            run => |executable, context_object, input, mode| { $crate::test_utils::run_program_with_input(executable, context_object, input, mode) }
        );
    };
}

/// Run and compare the interpreter vs JIT (with and ELF program)
///
/// The optional trailing `run => |..| body` is explained in [`test_interpreter_and_jit!`].
#[macro_export]
macro_rules! test_interpreter_and_jit_elf {
    (register, $loader:expr, $syscall_name:expr => $syscall:ty) => {
        <$syscall as $crate::program::BuiltinFunctionDefinition<_>>::register(&mut $loader, $syscall_name).unwrap();
    };
    ($source:expr, $config:expr, $mem:expr, ($($syscall_name:expr => $syscall:ty),* $(,)?), $context_object:expr, $expected_result:expr, run => $($run:tt)+) => {
        let mut file = File::open($source).unwrap();
        let mut elf = Vec::new();
        file.read_to_end(&mut elf).unwrap();
        #[allow(unused_mut)]
        {
            let mut loader = BuiltinProgram::new_loader($config);
            $(test_interpreter_and_jit_elf!(register, loader, $syscall_name => $syscall);)*
            let mut executable = Executable::<TestContextObject>::from_elf(&elf, Arc::new(loader)).unwrap();
            test_interpreter_and_jit!(executable, $mem, $context_object, $expected_result, run => $($run)+);
        }
    };
    ($source:expr, $mem:expr, ($($syscall_name:expr => $syscall_function:expr),* $(,)?), $context_object:expr, $expected_result:expr, run => $($run:tt)+) => {
        test_interpreter_and_jit_elf!($source, Config::default(), $mem, ($($syscall_name => $syscall_function),*), $context_object, $expected_result, run => $($run)+);
    };
    ($source:expr, $config:expr, $mem:expr, ($($syscall_name:expr => $syscall:ty),* $(,)?), $context_object:expr, $expected_result:expr $(,)?) => {
        test_interpreter_and_jit_elf!($source, $config, $mem, ($($syscall_name => $syscall),*), $context_object, $expected_result, run => |executable, context_object, input, mode| { $crate::test_utils::run_program_with_input(executable, context_object, input, mode) });
    };
    ($source:expr, $mem:expr, ($($syscall_name:expr => $syscall_function:expr),* $(,)?), $context_object:expr, $expected_result:expr $(,)?) => {
        test_interpreter_and_jit_elf!($source, Config::default(), $mem, ($($syscall_name => $syscall_function),*), $context_object, $expected_result);
    };
}
