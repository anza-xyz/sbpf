//! Starting the execution of the guest BPF code.

use super::supporting_code::{address, load_bpf_register, Asm, SupportingCode};
use crate::codegen::generate::{self, Reg, TemplateOpcode};
use crate::codegen::host;
use crate::codegen::{finish_execution, initial_meter};
use crate::ebpf;
use crate::elf::Executable;
use crate::memory_region::{MappingHeader, MemoryRegion};
use crate::program::{JitProgram, SBPFVersion};
use crate::vm::{Config, ContextObject, EbpfVm};
use dynasmrt::{DynasmApi, DynasmLabelApi};
use std::convert::TryFrom;
use std::num::NonZeroU64;

/// Run `executable` starting at `vm.registers[11]`, with `vm.previous_instruction_meter` as the
/// budget.
///
/// `jit` is the `pc_section` and the machine code (in executable memory) of the JIT output for the
/// `executable`, or `None` to interpret it.
///
/// This function implements the host-side logic for starting the execution of the guest.
pub(in crate::codegen) fn enter<C: ContextObject>(
    executable: &Executable<C>,
    jit: Option<&JitProgram>,
    vm: &mut EbpfVm<C>,
) {
    let version = executable.get_sbpf_version();
    let (bpf_vm_addr, bpf) = executable.get_text_bytes();
    let pc = vm.registers[11] as usize;
    let (start_addr, insn, jit_pc_section, code) = match jit {
        Some(program) => {
            let (pc_section, text_section) = (program.pc_section(), program.text_section());
            (
                (text_section.as_ptr() as usize).wrapping_add(pc_section[pc] as usize),
                bpf.as_ptr()
                    .wrapping_add(ebpf::INSN_SIZE.wrapping_add(program.random_key as usize)),
                pc_section.as_ptr(),
                text_section.as_ptr(),
            )
        }
        None => {
            // `pc` is bounds checked by the indexing below.
            let starting_insn = bpf.as_chunks::<{ ebpf::INSN_SIZE }>().0[pc];
            let opcode = TemplateOpcode::of(u64::from_le_bytes(starting_insn));
            (
                generate::interpreter_step(version, opcode) as usize,
                bpf.as_ptr()
                    .wrapping_add(pc.wrapping_add(1).wrapping_mul(ebpf::INSN_SIZE)),
                std::ptr::null(),
                generate::interpreter(version).steps.as_ptr(),
            )
        }
    };
    let supports = SupportingCode::get(version);
    let config = executable.get_config();
    let meter = initial_meter(bpf, vm);
    let (max_call_depth, stack_frame_size) = (config.max_call_depth, config.stack_frame_size);
    let stack_frame_bump = if version.manual_stack_frame_bump() {
        0
    } else {
        stack_frame_size as u64
    };
    let FastStackAccess {
        check: stack_check,
        base: stack_base,
        k: stack_check_k,
        switch: stack_check_switch,
    } = fast_stack_access(vm, config, version);
    let mapping = vm.context().active_mapping();
    // The memory supports find the aligned region of an address by its upper 32 bits.
    assert_eq!(
        mapping.header.virtual_address_bits as usize,
        ebpf::VIRTUAL_ADDRESS_BITS,
        "parrot requires aligned regions of `ebpf::MM_REGION_SIZE`"
    );
    let memory: *mut MappingHeader = std::ptr::from_mut(mapping).cast();
    vm.memory_mapping = memory;
    let memory_regions = memory
        .cast::<u8>()
        .wrapping_add(MappingHeader::LAYOUT.size())
        .cast();
    let mut frame = Frame {
        translate_load: host::translate_load::<C> as *const u8,
        translate_store: host::translate_store::<C> as *const u8,
        vm: std::ptr::from_mut(vm).cast(),
        memory_regions,
        exit: std::ptr::null(),
        next_insn: bpf
            .as_ptr()
            .wrapping_add(pc.wrapping_add(1).wrapping_mul(ebpf::INSN_SIZE)),
        text_section: bpf.as_ptr(),
        text_section_len: bpf.len() as u64,
        text_section_limit: bpf.as_ptr_range().end,
        text_section_host_to_vm: bpf_vm_addr.wrapping_sub(bpf.as_ptr() as u64),
        jit_pc_section,
        code,
        call_dispatcher: host::call_dispatcher::<C>(version),
        function_registry: std::ptr::from_ref(executable.get_function_registry()).cast(),
        callx: std::ptr::with_exposed_provenance(supports.callx as usize),
        calls_remaining: max_call_depth as u64,
        stack_frame_bump,
        stack_check,
        stack_base,
        stack_check_k,
        stack_check_switch,
    };
    let exit_code: u64;
    let last_pc_address: u64;
    let remaining: u64;
    let r0: u64;
    // SAFETY:
    //
    // Contract from `asm!`: r[asm.rules.reg-not-input]: Any registers not specified as inputs will
    // contain an undefined value on entry to the assembly code.
    //
    // Contract from `asm!`: r[asm.rules.reg-not-output]: Any registers not specified as outputs
    // must have the same value upon exiting the assembly code as they had on entry, otherwise
    // behavior is undefined.
    //
    // Contract from `asm!`: r[asm.rules.unwind]: Behavior is undefined if execution unwinds out of
    // the assembly code. This also applies if the assembly code calls a function which then
    // unwinds.
    //
    // Contract from `asm!`: r[asm.rules.mem-same-as-ffi]: The set of memory locations that assembly
    // code is allowed to read and write are the same as those allowed for an FFI function. If the
    // `readonly` option is set, then only memory reads are allowed. If the `nomem` option is set
    // then no reads or writes to memory are allowed.
    //
    // Contract from `asm!`: r[asm.rules.stack-below-sp]: Unless the `nostack` option is set,
    // assembly code is allowed to use stack space below the stack pointer. On entry to the assembly
    // code the stack pointer is guaranteed to be suitably aligned (according to the target ABI) for
    // a function call. You are responsible for making sure you don't overflow the stack (e.g. use
    // stack probing to ensure you hit a guard page). You should adjust the stack pointer when
    // allocating stack memory as required by the target ABI. The stack pointer must be restored to
    // its original value before leaving the assembly code.
    //
    // Contract from `asm!`: r[asm.rules.x86-df]: On x86, the direction flag (DF in `EFLAGS`) is
    // clear on entry to the assembly code and must be clear on exit.
    //
    // Contract from `asm!`: r[asm.rules.x86-x87]: On x86, the x87 floating-point register stack
    // must remain unchanged unless all of the `st([0-7])` registers have been marked as clobbered
    // with `out("st(0)") _, out("st(1)") _, ...`.
    //
    // Contract from `asm!`: r[asm.rules.x86-prefix-restriction]: On x86, inline assembly must not
    // end with an instruction prefix (such as `LOCK`) that would apply to instructions generated by
    // the compiler.
    //
    // Evidence: The code only relies on the values of the registers that are inputs (`rsi`, `r8`,
    // `rax`, `rcx` and `rdx`). Of the general purpose registers, `rbx` is pushed and popped,
    // `entry_point` restores `rbp` and `rsp` (with `leave`, whichever depth of internal calls
    // `exit` or `terminate` jumps back from), and the rest are outputs, as are all the registers
    // `clobber_abi("sysv64")` covers, so nothing else is changed on exit. The host functions that
    // the generated code calls are `extern "sysv64"`, which does not unwind (a panic in them
    // aborts). The memory the code accesses is reachable from the pointers passed in, just like for
    // an FFI function. The stack is used below the stack pointer with pushes and calls. Nothing the
    // code emits sets the direction flag or uses x87.
    unsafe {
        std::arch::asm!(
            "push rbx",
            "call r8",
            "pop rbx",
            inout("rsi") &raw mut frame => r0,
            inout("r8") supports.entry_point => _,
            inout("rax") insn => exit_code,
            inout("rcx") start_addr => last_pc_address,
            inout("rdx") meter => remaining,
            lateout("rdi") _,
            lateout("r9") _,
            lateout("r10") _,
            lateout("r11") _,
            lateout("r12") _,
            lateout("r13") _,
            lateout("r14") _,
            lateout("r15") _,
            clobber_abi("sysv64")
        );
    }
    let last_pc = last_pc_address.wrapping_sub(bpf.as_ptr() as u64)
        / const { NonZeroU64::new(ebpf::INSN_SIZE as u64).unwrap() };
    finish_execution(vm, exit_code as i8, remaining, r0, last_pc);
}

/// Reach of the 16-bit offsets in `r10`-relative accesses.
const STACK_ACCESS_REACH: u64 = i16::MIN.unsigned_abs() as u64;

/// The data needed for fast `r10`-relative stack accesses.
///
/// The approach used here depends on the stack being longer than twice `STACK_ACCESS_REACH` (plus 7
/// for the width of an access of up to 8 bytes). Because of this property each access has to test
/// at most one boundary:
///
/// * If `r10 ± STACK_ACCESS_REACH` cannot go past either end of the stack region, no check is
///   necessary;
/// * If `r10 - STACK_ACCESS_REACH` can go past the start of the stack region, only the start needs
///   to be checked (low mode);
/// * If `r10 + STACK_ACCESS_REACH` can go past the end of the stack region, only the end needs to
///   be checked (high mode).
///
/// Which of the three cases above applies can be determined at the time when `r10` changes, which
/// is a much rarer operation compared to stack accesses.
///
/// We construct and maintain some shadow state: `check` such that `sign(off + check) = 0`
/// indicates an in-bounds access, and `base` such that `base + off + check` is then the host
/// address of `r10 + off`.
struct FastStackAccess {
    /// The value checked and added to the offset, see above. Calls move it along with `r10`. If the
    /// stack region is not suitable for this scheme, it keeps the sign bit set for every access at
    /// every call depth, so that all of them take the slow path.
    check: u64,
    /// The host address the checked offset is relative to.
    base: u64,
    /// How much `check` and `base` change by when switching from the low mode to the high mode,
    /// or 0 if disabled.
    k: u64,
    /// The lowest offset of `r10` into the stack region in the high mode. The `check` of the high
    /// mode is then at least `switch + k`.
    switch: u64,
}

/// [`FastStackAccess`] at the start of an execution.
fn fast_stack_access<C: ContextObject>(
    vm: &mut EbpfVm<C>,
    config: &Config,
    version: SBPFVersion,
) -> FastStackAccess {
    const DISABLED: FastStackAccess = FastStackAccess {
        check: (1 << 63) + STACK_ACCESS_REACH,
        base: 0,
        k: 0,
        switch: 0,
    };
    if version.manual_stack_frame_bump() {
        return DISABLED;
    }
    // Calls move `check` up by a stack frame each, and for `DISABLED` the limits for call count
    // must be within range of the fast stack access checks.
    let frames = (config.max_call_depth.saturating_sub(1) as u64)
        .checked_mul(config.stack_frame_size as u64);
    assert!(
        frames.is_some_and(|frames| frames <= (1 << 63) - 2 * STACK_ACCESS_REACH),
        "the stack frames are too large"
    );
    let r10 = vm.registers[ebpf::FRAME_PTR_REG];
    let Some((_, region)) = vm.memory().find_region(ebpf::MM_STACK_START) else {
        return DISABLED;
    };
    let range = region.vm_addr_range();
    let len = region.len() as u64;
    let deepest = frames.and_then(|frames| r10.checked_add(frames));
    // `r10` is in the stack region at every call depth, and `switch >= STACK_ACCESS_REACH`.
    if !region.host_buffer().is_mutable()
        || len < 2 * STACK_ACCESS_REACH + 7
        || r10 < range.start
        || deepest.is_none_or(|deepest| deepest > range.end)
    {
        return DISABLED;
    }
    let host = region.host_buffer().ptr_mut().expose_provenance() as u64;
    let lim = len.wrapping_sub(7);
    let k = (1u64 << 63).wrapping_sub(lim);
    let switch = lim.wrapping_sub(STACK_ACCESS_REACH).wrapping_add(1);
    let offset = r10.wrapping_sub(range.start);
    let (check, base) = if offset < switch {
        (offset, host)
    } else {
        (offset.wrapping_add(k), host.wrapping_sub(k))
    };
    FastStackAccess {
        check,
        base,
        k,
        switch,
    }
}

/// The displacement [`Frame`]'s `field` from `rbp` base.
///
/// This will verify that the optimal type for displacement is used and that the displacement fits
/// into the selected type. If fields were to be reordered such that any of the displacements would
/// become invalid the compilation will fail.
///
/// # Examples
///
/// ```ignore
/// x64asm!(out
///     ; mov rax, [ BYTE frame_disp!(exit) + rbp ]
///     ; mov rax, [ frame_disp!(DWORD vm) + rbp ]
/// )
/// ```
macro_rules! frame_disp {
    ($field:ident) => {
        const {
            use $crate::codegen::x64::entry::Frame;
            let displacement = (std::mem::offset_of!(Frame, $field) as isize)
                .wrapping_sub(std::mem::size_of::<Frame>() as isize);
            assert!(
                displacement >= i8::MIN as isize,
                "the frame field is out of reach of a byte displacement"
            );
            displacement as i8
        }
    };
    (DWORD $field:ident) => {
        const {
            use $crate::codegen::x64::entry::Frame;
            let displacement = (std::mem::offset_of!(Frame, $field) as isize)
                .wrapping_sub(std::mem::size_of::<Frame>() as isize);
            assert!(
                displacement < i8::MIN as isize,
                "the frame field is within reach of a byte displacement, use `frame_disp!(field)`"
            );
            assert!(displacement >= i32::MIN as isize);
            displacement as i32
        }
    };
}
pub(super) use frame_disp;

/// The state of an execution.
///
/// [`SupportingCode::entry_point`] copies it right below its frame pointer.
///
/// These fields can be referred at any time in guest code with `[BYTE frame_disp!(field) + rbp]` or
/// `[frame_disp!(DWORD field) + rbp]` depending on the field offset.
#[repr(C)]
pub(super) struct Frame {
    /// [`host::translate_load`] for the [`ContextObject`] of the VM.
    pub(super) translate_load: *const u8,
    /// [`host::translate_store`] for the [`ContextObject`] of the VM.
    pub(super) translate_store: *const u8,
    /// See [`FastStackAccess::k`].
    pub(super) stack_check_k: u64,
    /// See [`FastStackAccess::switch`].
    pub(super) stack_check_switch: u64,
    /// The `FunctionRegistry<usize>` of the executable.
    pub(super) function_registry: *const u8,
    /// The [`EbpfVm`].
    pub(super) vm: *mut u8,
    /// The regions of [`EbpfVm::memory_mapping`], which its header precedes by
    /// [`MappingHeader::LAYOUT`].
    ///
    /// This allows memory operations reference this field directly without having to suffer a
    /// dependent-load through the `vm` field.
    pub(super) memory_regions: *mut MemoryRegion,
    /// Where `terminate` jumps to. Set up by [`SupportingCode::entry_point`].
    pub(super) exit: *const u8,
    /// The address of the instruction following the target of the call (or the call just executed)
    /// in anticipation of possible invalid instruction exception.
    pub(super) next_insn: *const u8,
    pub(super) text_section: *const u8,
    /// Length of `text_section` in bytes.
    pub(super) text_section_len: u64,
    /// The end of `text_section`.
    pub(super) text_section_limit: *const u8,
    /// Translates host addresses within `text_section` to VM addresses.
    pub(super) text_section_host_to_vm: u64,
    /// For the JIT output: offset in `jit_text_section` of the machine code for each instruction
    /// of `text_section`. Null for the interpreter.
    pub(super) jit_pc_section: *const u32,
    /// Code being executed. For JIT the generated machine code, for interpreter the steps base.
    pub(super) code: *const u8,
    /// See [`host::call_dispatcher`].
    pub(super) call_dispatcher: *const u8,
    /// [`SupportingCode::callx`] appropriate for the version.
    pub(super) callx: *const u8,
    /// How many more internal calls there can be before `CallDepthExceeded`.
    pub(super) calls_remaining: u64,
    /// How much a call moves the frame pointer by.
    pub(super) stack_frame_bump: u64,
    /// An access of up to 8 bytes at `r10 + off` is done directly at
    /// `stack_base + off + stack_check` if `off + stack_check` is below `2^63`. Moves along with
    /// `r10`, see [`FastStackAccess`].
    pub(super) stack_check: u64,
    /// The host address that `off + stack_check` is relative to, see [`FastStackAccess::base`].
    pub(super) stack_base: u64,
}

/// The guest-side part of starting the execution of the guest code.
///
/// The supporting function generated here (see [`SupportingCode`]) is called by [`enter`].
pub(super) fn entry_point(out: &mut Asm, base: u32) -> u32 {
    // Expects `rsi` to point at the `Frame`, `RINSN` and `RMETER` to be initialized to their
    // namesakes, and `rcx` to the machine code (jitted or interpreter step) for the first BPF
    // instruction to execute.
    let start = address(out, base, true);
    let after_dispatch = out.new_dynamic_label();
    const FRAME_SIZE: i32 = std::mem::size_of::<Frame>() as i32;
    let reserved_size = i32::try_from(std::mem::size_of::<Frame>().next_multiple_of(16)).unwrap();
    x64asm!(out
        ; push rbp
        ; mov rbp, rsp
        ; sub rsp, reserved_size
        ; push rcx
        ; lea rdi, [rbp + FRAME_SIZE.wrapping_neg()]
        ;; const { assert!(FRAME_SIZE % 8 == 0) }
        ; mov ecx, FRAME_SIZE / 8
        ; rep movsq // SYSV ABI: The direction flag is clear on function entry.
        // `exit` jumps to `after_dispatch` from whatever depth of internal calls it's at.
        ; lea rdi, [ => after_dispatch ]
        ; mov [BYTE frame_disp!(exit) + rbp], rdi
        ; mov rcx, [BYTE frame_disp!(vm) + rbp]
        ;; for reg in Reg::ALL { load_bpf_register(out, reg) }
        // Faster to pop+call than call a stack slot.
        ; pop rcx
        ; call rcx
        // `terminate` and exit leave the exit code in `al`, the address of the instruction
        // following the last one executed in `RTEMP`, and r0 is in `rsi`.
        ;=>after_dispatch
        ; leave
        ; ret
    );

    start
}
