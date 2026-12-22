//! Code shared by the JIT and the interpreters of all SBPF versions, generated once into its own
//! executable memory below 2 GiB, so that it can be called with a more concise instruction
//! sequence.

use super::*;
use crate::codegen::generate::InterpreterGenerator;
use crate::codegen::host::{self, HostCallStatus};
use crate::codegen::{
    SIG_CALL_DEPTH_EXCEEDED, SIG_CALL_OUTSIDE_TEXT_SEGMENT, SIG_DIVIDE_BY_ZERO,
    SIG_DIVIDE_OVERFLOW, SIG_INVALID_INSN, SIG_PROGRAM_RESULT,
};
use crate::memory_management::{Mapping, ReadExecute};
use dynasmrt::x64::X64Relocation;
use dynasmrt::{DynamicLabel, DynasmApi, DynasmLabelApi, VecAssembler};
use std::sync::LazyLock;

/// The routines available to call with `invoke_support`.
///
/// All routines expect `RTEMP` to contain the address of the next BPF instruction (cf.
/// `load_next_insn_addr`.)
pub(in crate::codegen) struct SupportingCode {
    /// `CALL_IMM` SBPFv3 onwards.
    pub(super) call_imm: u32,
    /// `CALL_REG` of the versions that have the register of the target in the instruction (SBPFv2
    /// and v3 onwards). One helper for each register containing the callee.
    pub(super) callx: [u32; Reg::COUNT],
    /// Syscall trampoline.
    pub(super) syscall: u32,
    /// Append registers and the pc at `RTEMP` to `vm.register_trace`.
    #[cfg(feature = "tracer")]
    pub(super) trace: u32,
    /// SBPFv0, v1 and v2 `CALL_IMM`.
    pub(super) v0v1v2_call_imm: u32,
    /// SBPFv0 and v1 `CALL_REG`.
    pub(super) v0v1_callx: u32,
    /// The entrypoint to set up the machine state VM execution expects.
    pub(super) entry_point: u32,
    pub(super) divide: DivideHelpers,
    pub(super) memory: MemoryHelpers,
    /// The addresses of all the generated code.
    #[cfg(feature = "runtime-dev")]
    code_range: std::ops::Range<u32>,
    /// The memory the code is in, which is never freed, as the supporting code is in a static.
    ///
    /// Otherwise only keeps the code mapped.
    #[cfg_attr(not(feature = "runtime-dev"), expect(dead_code))]
    pub(in crate::codegen) code: Mapping<ReadExecute>,
}

mod call;
mod divide;
mod memory;

pub(super) use divide::{DivOp, DivideHelpers, Width};
pub(super) use memory::MemoryHelpers;

pub(super) type Asm = VecAssembler<X64Relocation>;

static SUPPORTING_CODE: LazyLock<SupportingCode> = LazyLock::new(SupportingCode::generate);

impl SupportingCode {
    /// How much memory we need for the supports. Increase as needed.
    const LEN: usize = 256 * 1024;

    pub(in crate::codegen) fn get() -> &'static SupportingCode {
        &SUPPORTING_CODE
    }

    /// The generated code, and the address of each of its routines.
    #[cfg(feature = "runtime-dev")]
    pub(in crate::codegen) fn debug_symbols(&self) -> (std::ops::Range<u32>, Vec<(String, usize)>) {
        let mut symbols = vec![
            ("call_imm".to_string(), self.call_imm as usize),
            ("v0v1v2_call_imm".to_string(), self.v0v1v2_call_imm as usize),
            ("v0v1_callx".to_string(), self.v0v1_callx as usize),
            ("syscall".to_string(), self.syscall as usize),
            ("entry_point".to_string(), self.entry_point as usize),
            // See `signals`, which are generated first.
            (
                "sig_meter_exceeded".to_string(),
                self.code_range.start as usize,
            ),
        ];
        for (reg, callx) in self.callx.iter().enumerate() {
            symbols.push((format!("callx_r{reg}"), *callx as usize));
        }
        #[cfg(feature = "tracer")]
        symbols.push(("trace".to_string(), self.trace as usize));
        self.memory.debug_symbols(&mut symbols);
        self.divide.debug_symbols(&mut symbols);
        (self.code_range.clone(), symbols)
    }

    fn generate() -> SupportingCode {
        #[cfg(feature = "runtime-dev")]
        let mut debug_image = super::super::debug::DebugImage::new("supports");
        let mapping = cfg_select! {
            feature = "runtime-dev" => debug_image.map_sub2g(Self::LEN),
            _ => Mapping::sub2g(Self::LEN),
        };
        let supports = Self::assemble(mapping);
        #[cfg(feature = "runtime-dev")]
        super::super::debug::finish_supporting_code(debug_image, &supports);
        supports
    }

    /// Assemble the supporting code into `mapping`, which it then runs from.
    fn assemble(mut mapping: Mapping) -> SupportingCode {
        let base = u32::try_from(mapping.as_ptr() as usize).unwrap();
        let mut out = Asm::new(usize::try_from(base).unwrap());
        Self::signals(&mut out);
        let call_imm = Self::call_imm(&mut out, base);
        let v0v1v2_call_imm = Self::v0v1v2_call_imm(&mut out, base);
        let (v0v1_callx, callx) = Self::callx(&mut out, base);
        let memory = MemoryHelpers::generate(&mut out, base);
        let syscall = Self::syscall(&mut out, base);
        #[cfg(feature = "tracer")]
        let trace = Self::trace(&mut out, base);
        let entry_point = entry::entry_point(&mut out, base);
        let divide = DivideHelpers::generate(&mut out, base);
        #[cfg(feature = "runtime-dev")]
        let code_range = base..base.wrapping_add(u32::try_from(out.offset().0).unwrap());
        let code = out
            .finalize()
            .expect("failed to resolve the supporting code");
        mapping
            .get_mut(..code.len())
            .expect("supporting code is too long!")
            .copy_from_slice(&code);
        Self {
            call_imm,
            callx,
            v0v1v2_call_imm,
            v0v1_callx,
            syscall,
            #[cfg(feature = "tracer")]
            trace,
            memory,
            entry_point,
            divide,
            #[cfg(feature = "runtime-dev")]
            code_range,
            code: mapping.protect(),
        }
    }
}

/// Where the code for the next support function in `out` should be generated.
pub(super) fn address(out: &mut Asm, base: u32, align_for_call: bool) -> u32 {
    if align_for_call {
        x64asm!(out; .align 16);
    }
    let offset = u32::try_from(out.offset().0).unwrap();
    base.checked_add(offset).unwrap()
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
        ; jmp QWORD [BYTE frame_disp!(exit) + rbp]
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
    fn trace(out: &mut Asm, base: u32) -> u32 {
        let start = address(out, base, true);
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
        if is_clobbered_by_sysv64(reg) {
            x64asm!(out; push Rq(reg));
        }
    }
    // An even number of pushes, as the stack was aligned.
    const { assert!(BPF_SYSV64_CLOBBERED.count_ones().is_multiple_of(2)) };
}

/// Undo [`push_for_sysv64_call`]. Does not touch the flags.
fn pop_after_sysv64_call(out: &mut Asm) {
    for &reg in Reg::ALL.iter().rev() {
        if is_clobbered_by_sysv64(reg) {
            x64asm!(out; pop Rq(reg));
        }
    }
    x64asm!(out
        ; pop RMETER
        ; pop RTEMP
    );
}

/// Whether a `sysv64` call clobbers the hardware register backing BPF `reg`.
fn is_clobbered_by_sysv64(reg: Reg) -> bool {
    BPF_SYSV64_CLOBBERED & 1 << u8::from(reg) != 0
}

/// Reload `reg` into `to` from stack slots spilled by [`push_for_sysv64_call`].
///
/// Stack pointer must be exactly as it was left by a preceding `push_for_sysv64_call`.
/// This function can only operate on registers that are clobbered by sysv64 ABI.
fn reload_pushed_for_sysv64_call(out: &mut Asm, to: u8, reg: Reg) {
    assert!(is_clobbered_by_sysv64(reg));
    let pushed_after = Reg::ALL
        .iter()
        // pushes are in order, offset from rsp has to be determined in reverse.
        .rev()
        .take_while(|&&r| r != reg)
        .filter(|&&r| is_clobbered_by_sysv64(r));
    let slot = i8::try_from(pushed_after.count().checked_mul(8).unwrap()).unwrap();
    x64asm!(out; mov Rq(to), [BYTE slot + rsp]);
}

/// Like [`push_for_sysv64_call`], but spill the BPF registers into [`EbpfVm::registers`].
///
/// Leaves the `EbpfVm` in `rax`.
fn spill_for_sysv64_call(out: &mut Asm) {
    x64asm!(out
        ; push RTEMP
        ; push RMETER
        ; mov rax, [DWORD frame_disp!(DWORD vm) + rbp]
    );
    for reg in Reg::ALL {
        if is_clobbered_by_sysv64(reg) {
            store_bpf_register(out, reg);
        }
    }
}

/// Undo [`spill_for_sysv64_call`], taking the BPF registers from [`EbpfVm::registers`]. Does not
/// touch the flags or `rax`.
fn reload_after_sysv64_call(out: &mut Asm) {
    // `RTEMP` is popped right after.
    x64asm!(out; mov rcx, [DWORD frame_disp!(DWORD vm) + rbp]);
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
fn debug_assert_bpf_call_stack_alignment(out: &mut Asm) {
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
        let divide_helper = supports
            .divide
            .get_unsigned(DivOp::Div, Width::W64, Reg(1), Reg(2));
        for (version, call_imm_helper) in [
            (SBPFVersion::V0, supports.v0v1v2_call_imm),
            (SBPFVersion::V1, supports.v0v1v2_call_imm),
            (SBPFVersion::V2, supports.v0v1v2_call_imm),
            (SBPFVersion::V3, supports.syscall),
            (SBPFVersion::V4, supports.syscall),
        ] {
            let divide = divide(version);
            let templates = jit_templates(version);
            let template = |opcode: TemplateOpcode| {
                let len = templates.insn_layout(opcode).len();
                &templates.code[opcode.index()][..len]
            };
            assert!(contains_address(template(divide), divide_helper));
            assert!(contains_address(template(call_imm), call_imm_helper));

            // SAFETY: `interpreter_step` points at the start of a step in the interpreter, which
            // is initialized, never mutated and never freed.
            let step = |opcode| unsafe {
                std::slice::from_raw_parts(
                    interpreter_step(version, opcode),
                    1 << InterpreterGenerator::STEP_SIZE_LOG2,
                )
            };
            assert!(contains_address(step(divide), divide_helper));
            assert!(contains_address(step(call_imm), call_imm_helper));
        }
    }
}
