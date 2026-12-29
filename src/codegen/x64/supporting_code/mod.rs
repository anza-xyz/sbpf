//! Routines called by the code generated for the BPF instructions.
//!
//! The JIT output and the interpreter each contain their own, which they call with a relative
//! `call`, as that is predicted better than an indirect one. For the JIT they are generated as
//! a position independent template.

use super::*;
use crate::codegen::generate::InterpreterGenerator;
use crate::codegen::host::{self, HostCallStatus};
use crate::codegen::{
    SIG_CALL_DEPTH_EXCEEDED, SIG_CALL_OUTSIDE_TEXT_SEGMENT, SIG_DIVIDE_BY_ZERO,
    SIG_DIVIDE_OVERFLOW, SIG_INVALID_INSN, SIG_PROGRAM_RESULT,
};
use dynasmrt::DynamicLabel;
use insn::{bpf_validate_meter, terminate};

/// The offsets of the routines available to call with `invoke_support`, from the start of the
/// interpreter or the JIT output they are in.
///
/// All routines expect `RTEMP` to contain the address of the next BPF instruction (cf.
/// `load_next_insn_addr`.)
pub(in crate::codegen) struct SupportingCode {
    /// `CALL_IMM`, except for the syscalls of the versions with `static_syscalls`.
    pub(super) call_imm: u32,
    /// `CALL_REG`.
    ///
    /// Expects the callee in `rax`, except for SBPFv0 and v1, which have the register in
    /// the immediate.
    pub(super) callx: u32,
    /// Syscall trampoline of the versions with `static_syscalls`.
    pub(super) syscall: Option<u32>,
    /// Append registers and the pc at `RTEMP` to `vm.register_trace`.
    #[cfg(feature = "tracer")]
    pub(super) trace: u32,
    /// The entrypoint to set up the machine state VM execution expects.
    pub(super) entry_point: u32,
    pub(super) divide: DivideHelpers,
    pub(super) memory: MemoryHelpers,
}

mod call;
mod divide;
mod memory;

pub(super) use divide::{DivOp, DivideHelpers, Width};
pub(super) use memory::MemoryHelpers;

impl SupportingCode {
    pub(in crate::codegen) fn generate<G: Generator + ?Sized>(out: &mut G) -> Self {
        Self::signals(out);
        let call_imm = Self::call_imm(out);
        let callx = Self::callx(out);
        let memory = MemoryHelpers::generate(out);
        let syscall = out.version().static_syscalls().then(|| Self::syscall(out));
        #[cfg(feature = "tracer")]
        let trace = Self::trace(out);
        let entry_point = entry::entry_point(out);
        let divide = DivideHelpers::generate(out);
        Self {
            call_imm,
            callx,
            syscall,
            #[cfg(feature = "tracer")]
            trace,
            entry_point,
            divide,
            memory,
        }
    }
}

/// The offset where the code for the next support function in `out` should be generated.
pub(super) fn entry<G: Generator + ?Sized>(out: &mut G) -> u32 {
    x64asm!(out; .align SUPPORTS_ALIGNMENT);
    u32::try_from(out.offset()).unwrap()
}

impl SupportingCode {
    /// Where the supporting functions continue when the instruction meter is exceeded.
    fn signals<G: Generator + ?Sized>(out: &mut G) {
        x64asm!(out
            ; ->sig_meter_exceeded:
            ;; terminate(out, SIG_EXCEEDED_MAX_INSTRUCTIONS)
        );
    }
}

#[cfg(feature = "tracer")]
impl SupportingCode {
    fn trace<G: Generator + ?Sized>(out: &mut G) -> u32 {
        let start = entry(out);
        spill_for_sysv64_call(out);
        for reg in Reg::ALL {
            if !is_clobbered_by_sysv64(reg) {
                store_bpf_register(out, reg);
            }
        }
        let pc_slot = i32::try_from(host::PC_SLOT).unwrap();
        x64asm!(out
            ; sub RTEMP, [BYTE frame_disp!(text_section) + rbp]
            ; shr RTEMP, 3
            ; dec RTEMP
            ; mov [rax + pc_slot], RTEMP
            ; mov rdi, rax
            ; mov rax, QWORD host::push_register_trace as *const u8 as i64
            ;; debug_assert_sysv64_call_stack_alignment(out)
            ; call rax
            ;; reload_after_sysv64_call(out)
            ; ret
        );
        start
    }
}

const fn reg_mask(regs: &[u8]) -> u16 {
    let mut mask = 0;
    let mut i = 0;
    while i < regs.len() {
        mask |= 1 << regs[i];
        i = i.checked_add(1).unwrap();
    }
    mask
}

/// General purpose registers not preserved across `sysv64` calls.
const SYSV64_CLOBBERED: u16 = reg_mask(&[RAX, RCX, RDX, RSI, RDI, R8, R9, R10, R11]);

/// The BPF registers among them.
const BPF_SYSV64_CLOBBERED: u16 = SYSV64_CLOBBERED & reg_mask(&GPREG_MAP);

/// Where `spill_for_sysv64_call` pushes `RTEMP` and `RMETER`, relative to `rsp` after it.
const SPILL_PUSHED_RTEMP: i8 = 8;
const SPILL_PUSHED_RMETER: i8 = 0;

/// Offset of the slot for `reg` in [`EbpfVm::registers`].
fn register_slot(reg: Reg) -> i32 {
    i32::try_from(host::register_slot(reg)).unwrap()
}

/// Push the BPF registers that a `sysv64` host function call would clobber.
///
/// This does not save `RINSN` as `invoke_support` will spill and restore itself.
///
/// Leaves the stack aligned for the call if it was after an even number of pushes. Does not touch
/// the registers or the flags.
fn push_for_sysv64_call<G: Generator + ?Sized>(out: &mut G) {
    for reg in Reg::ALL {
        if is_clobbered_by_sysv64(reg) {
            x64asm!(out; push Rq(reg));
        }
    }
    // An even number of pushes, as the stack was aligned.
    const { assert!(BPF_SYSV64_CLOBBERED.count_ones().is_multiple_of(2)) };
}

/// Undo [`push_for_sysv64_call`]. Does not touch the flags.
fn pop_after_sysv64_call<G: Generator + ?Sized>(out: &mut G) {
    for &reg in Reg::ALL.iter().rev() {
        if is_clobbered_by_sysv64(reg) {
            x64asm!(out; pop Rq(reg));
        }
    }
}

/// Whether a `sysv64` call clobbers the hardware register backing BPF `reg`.
fn is_clobbered_by_sysv64(reg: Reg) -> bool {
    BPF_SYSV64_CLOBBERED & 1 << u8::from(reg) != 0
}

/// Like pushing `RTEMP` and `RMETER` and then [`push_for_sysv64_call`], but spill the BPF registers
/// into [`EbpfVm::registers`].
///
/// Leaves the `EbpfVm` in `rax`.
fn spill_for_sysv64_call<G: Generator + ?Sized>(out: &mut G) {
    x64asm!(out
        ; push RTEMP
        ; push RMETER
        ; mov rax, [BYTE frame_disp!(vm) + rbp]
    );
    for reg in Reg::ALL {
        if is_clobbered_by_sysv64(reg) {
            store_bpf_register(out, reg);
        }
    }
}

/// Undo [`spill_for_sysv64_call`], taking the BPF registers from [`EbpfVm::registers`]. Does not
/// touch the flags or `rax`.
fn reload_after_sysv64_call<G: Generator + ?Sized>(out: &mut G) {
    // `RTEMP` is popped right after.
    x64asm!(out; mov rcx, [BYTE frame_disp!(vm) + rbp]);
    for reg in Reg::ALL {
        if is_clobbered_by_sysv64(reg) {
            load_bpf_register(out, reg);
        }
    }
    x64asm!(out
        ; pop RMETER
        ; pop RTEMP
    );
}

/// Store the BPF register `reg` into [`EbpfVm::registers`]
///
/// Expects `EbpfVm` in `rax`.
fn store_bpf_register<G: Generator + ?Sized>(out: &mut G, reg: Reg) {
    // Spelled out with `rax`, as a register operand makes `dynasm` encode the address with a SIB
    // byte and a 32-bit displacement.
    match i8::try_from(register_slot(reg)) {
        Ok(slot) => x64asm!(out; mov [BYTE slot + rax], Rq(reg)),
        Err(_) => {
            let slot = register_slot(reg);
            x64asm!(out; mov [DWORD slot + rax], Rq(reg))
        }
    }
}

/// Load the BPF register `reg` from [`EbpfVm::registers`]
///
/// Expects `EbpfVm` in `rcx`.
pub(super) fn load_bpf_register<G: Generator + ?Sized>(out: &mut G, reg: Reg) {
    // See `store_bpf_register`.
    match i8::try_from(register_slot(reg)) {
        Ok(slot) => x64asm!(out; mov Rq(reg), [BYTE slot + rcx]),
        Err(_) => {
            let slot = register_slot(reg);
            x64asm!(out; mov Rq(reg), [DWORD slot + rcx])
        }
    }
}

/// Trap if the stack is not aligned for a host function call.
fn debug_assert_sysv64_call_stack_alignment<G: Generator + ?Sized>(out: &mut G) {
    if !crate::codegen::debug::options().stack_checks {
        return;
    }
    let aligned = out.new_dynamic_label();
    x64asm!(out
        ; test esp, 15
        ; jz =>aligned
        ; int3
        ; =>aligned
    );
}

/// Trap if the stack is not aligned for an internal call of BPF code.
fn debug_assert_bpf_call_stack_alignment<G: Generator + ?Sized>(out: &mut G) {
    if !crate::codegen::debug::options().stack_checks {
        return;
    }
    let (aligned, misaligned) = (out.new_dynamic_label(), out.new_dynamic_label());
    x64asm!(out
        ; test esp, 7
        ; jnz =>misaligned
        ; bt esp, 3
        ; jc =>aligned
        ; =>misaligned
        ; int3
        ; =>aligned
    );
}
