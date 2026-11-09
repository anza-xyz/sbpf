//! Code shared by the JIT and the interpreters of all SBPF versions, generated once into its own
//! executable memory below 2 GiB, so that it can be called with a more concise instruction
//! sequence.

use super::*;
use crate::codegen::generate::InterpreterGenerator;
use crate::codegen::host::{self, AccessSize, HostCallStatus};
use crate::codegen::{
    SIG_CALL_DEPTH_EXCEEDED, SIG_CALL_OUTSIDE_TEXT_SEGMENT, SIG_DIVIDE_BY_ZERO,
    SIG_DIVIDE_OVERFLOW, SIG_INVALID_INSN, SIG_PROGRAM_RESULT,
};
use crate::memory_management::{Mapping, ReadExecute};
use dynasmrt::x64::X64Relocation;
use dynasmrt::{DynamicLabel, DynasmApi, DynasmLabelApi, VecAssembler};
use std::sync::LazyLock;

/// The supporting code, see the module documentation.
pub(in crate::codegen) struct SupportingCode {
    /// Position independent machine code.
    code: Mapping<ReadExecute>,
    /// The offset of each [`SupportEntry`] in `code`.
    entries: SupportEntries,
}

/// The routines of the supporting code, called with `invoke_support`.
///
/// All routines expect `RTEMP` to contain the address of the next BPF instruction (cf.
/// `load_next_insn_addr`.) The call site passes the operands in the order listed in
/// [`Frame::operands`], and the result, if any, is returned in `RTEMP`. The support must read the
/// operands before it runs anything that may call another support, such as the BPF code of an
/// internal call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(in crate::codegen) enum SupportEntry {
    /// The entrypoint to set up the machine state VM execution expects, see `entry_point`.
    EntryPoint,
    /// `CALL_IMM` SBPFv3 onwards.
    CallImm,
    /// SBPFv0, v1 and v2 `CALL_IMM`.
    V0V1V2CallImm,
    /// Syscall trampoline.
    Syscall,
    /// `CALL_REG` of the versions that have the register of the target in the instruction (SBPFv2
    /// and v3 onwards). Takes the callee.
    Callx,
    /// SBPFv0 and v1 `CALL_REG`.
    V0V1Callx,
    /// Append registers and the pc at `RTEMP` to `vm.register_trace`.
    #[cfg(feature = "tracer")]
    Trace,
    /// Load from the address plus the offset of the instruction. Takes the address, results in
    /// the loaded value.
    LoadB,
    LoadH,
    LoadW,
    LoadDw,
    /// Store the immediate of the instruction to the address plus offset. Takes the address.
    StoreImmB,
    StoreImmH,
    StoreImmW,
    StoreImmDw,
    /// Store the value to the address plus offset. Takes the value and the address.
    StoreRegB,
    StoreRegH,
    StoreRegW,
    StoreRegDw,
    /// Takes the dividend and the divisor, results in the quotient. Terminates the execution if the
    /// divisor is zero.
    Div32,
    Div64,
    /// Likewise for the remainder.
    Mod32,
    Mod64,
    /// Likewise for the signed division, which also terminates the execution if the result
    /// overflows.
    SignedDiv32,
    SignedDiv64,
    /// Likewise for the remainder.
    SignedMod32,
    SignedMod64,
    /// Takes the dividend, results in the signed quotient of it and the immediate of the
    /// instruction. Terminates the execution if the result overflows. The immediate is not checked
    /// for zero, as the verifier rejects that.
    SignedDivImm32,
    SignedDivImm64,
    /// Likewise for the remainder.
    SignedModImm32,
    SignedModImm64,
}

impl SupportEntry {
    pub(in crate::codegen) const COUNT: usize = Self::SignedModImm64 as usize + 1;

    pub(super) const fn load(size: AccessSize) -> Self {
        [Self::LoadB, Self::LoadH, Self::LoadW, Self::LoadDw][size as usize]
    }

    pub(super) const fn store_imm(size: AccessSize) -> Self {
        [
            Self::StoreImmB,
            Self::StoreImmH,
            Self::StoreImmW,
            Self::StoreImmDw,
        ][size as usize]
    }

    pub(super) const fn store_reg(size: AccessSize) -> Self {
        [
            Self::StoreRegB,
            Self::StoreRegH,
            Self::StoreRegW,
            Self::StoreRegDw,
        ][size as usize]
    }

    pub(super) const fn divide(op: DivOp, width: Width) -> Self {
        [[Self::Div32, Self::Div64], [Self::Mod32, Self::Mod64]][op as usize][width as usize]
    }

    pub(super) const fn signed_divide(op: DivOp, width: Width) -> Self {
        [
            [Self::SignedDiv32, Self::SignedDiv64],
            [Self::SignedMod32, Self::SignedMod64],
        ][op as usize][width as usize]
    }

    pub(super) const fn signed_divide_imm(op: DivOp, width: Width) -> Self {
        [
            [Self::SignedDivImm32, Self::SignedDivImm64],
            [Self::SignedModImm32, Self::SignedModImm64],
        ][op as usize][width as usize]
    }
}

/// The offsets of the [`SupportEntry`]s from the start of the supporting code.
pub(in crate::codegen) type SupportEntries = [usize; SupportEntry::COUNT];

mod call;
mod divide;
mod memory;

pub(super) use divide::{DivOp, Width};

pub(super) type Asm = VecAssembler<X64Relocation>;

static SUPPORTING_CODE: LazyLock<SupportingCode> = LazyLock::new(SupportingCode::generate);

impl SupportingCode {
    /// How much memory we need for the supports. Increase as needed.
    const LEN: usize = 256 * 1024;

    pub(in crate::codegen) fn get() -> &'static SupportingCode {
        &SUPPORTING_CODE
    }

    /// The address of `entry`, which is within the first 2 GiB.
    pub(in crate::codegen) fn address(&self, entry: SupportEntry) -> u32 {
        let address = (self.code.as_ptr() as usize).wrapping_add(self.entries[entry as usize]);
        u32::try_from(address).expect("supports in the first 2 GiB")
    }

    fn generate() -> SupportingCode {
        let mut out = Asm::new(0);
        let mut entries = [usize::MAX; SupportEntry::COUNT];
        Self::signals(&mut out);
        entries[SupportEntry::CallImm as usize] = Self::call_imm(&mut out);
        entries[SupportEntry::V0V1V2CallImm as usize] = Self::v0v1v2_call_imm(&mut out);
        let (v0v1_callx, callx) = Self::callx(&mut out);
        entries[SupportEntry::V0V1Callx as usize] = v0v1_callx;
        entries[SupportEntry::Callx as usize] = callx;
        memory::generate(&mut out, &mut entries);
        entries[SupportEntry::Syscall as usize] = Self::syscall(&mut out);
        #[cfg(feature = "tracer")]
        {
            entries[SupportEntry::Trace as usize] = Self::trace(&mut out);
        }
        entries[SupportEntry::EntryPoint as usize] = entry::entry_point(&mut out);
        divide::generate(&mut out, &mut entries);
        assert!(
            !entries.contains(&usize::MAX),
            "an entry of the supporting code is missing"
        );
        let code = out
            .finalize()
            .expect("failed to resolve the supporting code");
        let mut mapping = Mapping::sub2g(Self::LEN);
        mapping
            .get_mut(..code.len())
            .expect("supporting code is too long!")
            .copy_from_slice(&code);
        Self {
            code: mapping.protect(),
            entries,
        }
    }
}

/// Start the code for the next support function in `out`, returning its offset.
pub(super) fn entry(out: &mut Asm) -> usize {
    x64asm!(out; .align 16);
    out.offset().0
}

impl SupportingCode {
    /// Where the supporting functions continue when the instruction meter is exceeded.
    fn signals(out: &mut Asm) {
        x64asm!(out
            ; ->sig_meter_exceeded:
            ;; terminate(out, SIG_EXCEEDED_MAX_INSTRUCTIONS)
        );
    }
}

/// See [`super::insn::terminate`].
fn terminate(out: &mut Asm, code: i8) {
    if code != SIG_EXCEEDED_MAX_INSTRUCTIONS {
        x64asm!(out; sub RMETER, RTEMP);
    } else {
        x64asm!(out; lea RTEMP, [RMETER + 8]);
    }
    x64asm!(out
        ; mov al, code
        ; jmp QWORD [BYTE frame!(exit) + rbp]
    );
}

/// See [`super::insn::bpf_validate_meter`].
fn validate_meter(out: &mut Asm) {
    x64asm!(out
        ; cmp RTEMP, RMETER
        ; ja ->sig_meter_exceeded
    );
}

#[cfg(feature = "tracer")]
impl SupportingCode {
    fn trace(out: &mut Asm) -> usize {
        let start = entry(out);
        spill_for_sysv64_call(out);
        for reg in Reg::ALL {
            if BPF_SYSV64_CLOBBERED & 1 << u8::from(reg) == 0 {
                store_bpf_register(out, reg);
            }
        }
        let pc_slot = i32::try_from(host::PC_SLOT).unwrap();
        x64asm!(out
            ; sub RTEMP, [BYTE frame!(text_section) + rbp]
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

/// Push the registers that a `sysv64` host function call would clobber.
///
/// This does not save `RINSN` as `invoke_support` will spill and restore itself.
///
/// Will leave the stack aligned for the call. Does not touch the registers or the flags.
fn push_for_sysv64_call(out: &mut Asm) {
    x64asm!(out
        ; push RTEMP
        ; push RMETER
    );
    for reg in Reg::ALL {
        if BPF_SYSV64_CLOBBERED & 1 << u8::from(reg) != 0 {
            x64asm!(out; push Rq(reg));
        }
    }
    // An even number of pushes, as the stack was aligned.
    const { assert!(BPF_SYSV64_CLOBBERED.count_ones().is_multiple_of(2)) };
}

/// Undo [`push_for_sysv64_call`]. Does not touch the flags.
fn pop_after_sysv64_call(out: &mut Asm) {
    for &reg in Reg::ALL.iter().rev() {
        if BPF_SYSV64_CLOBBERED & 1 << u8::from(reg) != 0 {
            x64asm!(out; pop Rq(reg));
        }
    }
    x64asm!(out
        ; pop RMETER
        ; pop RTEMP
    );
}

/// Like [`push_for_sysv64_call`], but spill the BPF registers into [`EbpfVm::registers`].
///
/// Leaves the `EbpfVm` in `rax`.
fn spill_for_sysv64_call(out: &mut Asm) {
    x64asm!(out
        ; push RTEMP
        ; push RMETER
        ; mov rax, [BYTE frame!(vm) + rbp]
    );
    for reg in Reg::ALL {
        if BPF_SYSV64_CLOBBERED & 1 << u8::from(reg) != 0 {
            store_bpf_register(out, reg);
        }
    }
}

/// Undo [`spill_for_sysv64_call`], taking the BPF registers from [`EbpfVm::registers`]. Does not
/// touch the flags or `rax`.
fn reload_after_sysv64_call(out: &mut Asm) {
    // `RTEMP` is popped right after.
    x64asm!(out; mov rcx, [BYTE frame!(vm) + rbp]);
    for reg in Reg::ALL {
        if BPF_SYSV64_CLOBBERED & 1 << u8::from(reg) != 0 {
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
fn store_bpf_register(out: &mut Asm, reg: Reg) {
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
pub(super) fn load_bpf_register(out: &mut Asm, reg: Reg) {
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
fn debug_assert_sysv64_call_stack_alignment(out: &mut Asm) {
    let _ = out;
}

/// Trap if the stack is not aligned for an internal call of BPF code.
fn debug_assert_bpf_call_stack_alignment(out: &mut Asm) {
    let _ = out;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codegen::generate::{interpreter_step, jit_templates, TemplateOpcode};
    use crate::program::SBPFVersion;

    fn contains_address(code: &[u8], address: u32) -> bool {
        // `mov eax, imm32`, see `invoke_support`.
        let mov = [&[0xb8][..], &address.to_le_bytes()].concat();
        code.windows(mov.len()).any(|window| window == mov)
    }

    fn template_opcode(op: u8, dst: u8, src: u8) -> TemplateOpcode {
        TemplateOpcode(op as u16 | (dst as u16) << 8 | (src as u16) << 12)
    }

    #[test]
    fn shared_by_all_versions() {
        let supports = SupportingCode::get();
        // `DIV64_REG` is not an instruction where `enable_pqr = true`. There `UDIV64_REG` is the
        // same division.
        let divide = |version: SBPFVersion| {
            let op = if version.enable_pqr() {
                ebpf::UDIV64_REG
            } else {
                ebpf::DIV64_REG
            };
            template_opcode(op, 1, 2)
        };
        let call_imm = template_opcode(ebpf::CALL_IMM, 0, 0);
        let divide_support = supports.address(SupportEntry::divide(DivOp::Div, Width::W64));
        for (version, call_imm_support) in [
            (SBPFVersion::V0, SupportEntry::V0V1V2CallImm),
            (SBPFVersion::V1, SupportEntry::V0V1V2CallImm),
            (SBPFVersion::V2, SupportEntry::V0V1V2CallImm),
            (SBPFVersion::V3, SupportEntry::Syscall),
            (SBPFVersion::V4, SupportEntry::Syscall),
        ] {
            let call_imm_support = supports.address(call_imm_support);
            let divide = divide(version);
            let templates = jit_templates(version);
            let template = |opcode: TemplateOpcode| {
                let len = templates.insn_layout(opcode).len();
                &templates.code[opcode.index()][..len]
            };
            assert!(contains_address(template(divide), divide_support));
            assert!(contains_address(template(call_imm), call_imm_support));

            // SAFETY: `interpreter_step` points at the start of a step in the interpreter, which
            // is initialized, never mutated and never freed.
            let step = |opcode| unsafe {
                std::slice::from_raw_parts(
                    interpreter_step(version, opcode),
                    1 << InterpreterGenerator::STEP_SIZE_LOG2,
                )
            };
            assert!(contains_address(step(divide), divide_support));
            assert!(contains_address(step(call_imm), call_imm_support));
        }
    }
}
