//! The helpers for `CALL_IMM` and `CALL_REG`: internal calls of BPF functions and syscalls.

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Callee {
    /// Absolute address, not yet known to be within the text section.
    AbsoluteAddress,
    /// The relative offset in the text section, known to be within it.
    CheckedOffset,
}

impl SupportingCode {
    /// Size of what [`Self::internal_call`] pushes for `EXIT` to pop.
    pub(in crate::codegen::x64) const CALL_FRAME_SIZE: i32 = 64;

    /// Call the BPF function given in `rax`.
    ///
    /// The meter must have been validated already. What this pushes and changes in the frame is
    /// undone by the `EXIT` of the callee, which returns to where the supporting function was called
    /// from.
    fn internal_call(out: &mut Asm, callee: Callee) {
        let [outside, too_deep, interpreted, resolved, high_stack_mode_switch, enter_callee] =
            std::array::from_fn(|_| out.new_dynamic_label());
        let insn_mask = (ebpf::INSN_SIZE as i8).checked_neg().unwrap();
        x64asm!(out
            ; sub QWORD [BYTE frame_disp!(calls_remaining) + rbp], 1
            // `jbe` rather than `jz`, to also catch `calls_remaining` having been 0.
            ; jbe =>too_deep
        );
        if callee == Callee::AbsoluteAddress {
            x64asm!(out
                ; sub rax, [BYTE frame_disp!(text_section) + rbp]
                ; cmp rax, [BYTE frame_disp!(text_section_len) + rbp]
                ; jae =>outside
                ; and rax, BYTE insn_mask
            );
        }
        x64asm!(out
            // For converting the meter back once the callee returns.
            ; push RTEMP
            ; mov RTEMP, rax
            ; add rax, [BYTE frame_disp!(text_section) + rbp]
            // Meter adjustments mirror the logic of the taken branch instruction.
            ; add RMETER, rax
            ; sub RMETER, [rsp]
            ; cmp QWORD [BYTE frame_disp!(jit_pc_section) + rbp], 0
            ; je =>interpreted

            ; shr RTEMP, 1
            ; add RTEMP, [BYTE frame_disp!(jit_pc_section) + rbp]
            ; mov WTEMP, [RTEMP]
            ; add RTEMP, [BYTE frame_disp!(code) + rbp]
            ; add rax, BYTE ebpf::INSN_SIZE as i8
            ; mov [BYTE frame_disp!(next_insn) + rbp], rax
            ; mov RINSN, [rsp + 16]
            ; jmp =>resolved

            ; =>interpreted
            ; movzx RTEMP, WORD [rax]
            ; shl RTEMP, InterpreterGenerator::STEP_SIZE_LOG2 as i8
            ; add RTEMP, [BYTE frame_disp!(code) + rbp]
            ; add RINSN, BYTE ebpf::INSN_SIZE as i8

            ; =>resolved
            ; push R6
            ; push R7
            ; push R8
            ; push R9
            // Depending on sBPF version, `r10` can be managed by the runtime or by the guest code.
            // This code currently handles both variants at the same time, but could be split out
            // into separate implementations as a minor optimization.
            ; push R10
            ; push QWORD [BYTE frame_disp!(stack_check) + rbp]
            ; push QWORD [BYTE frame_disp!(stack_base) + rbp]

            // Maintain fields for fast stack accesses, see [`entry::FastStackAccess`].
            // frame.stack_check += frame.stack_frame_bump
            ; mov R10, [BYTE frame_disp!(stack_frame_bump) + rbp]
            ; add R10, [BYTE frame_disp!(stack_check) + rbp]
            ; mov [BYTE frame_disp!(stack_check) + rbp], R10
            // Whether the call switches from the low mode to the high mode, that is, whether
            // `frame.stack_check_switch <= frame.stack_check < (switch + k)`.
            ; sub R10, [DWORD frame_disp!(DWORD stack_check_switch) + rbp]
            ; cmp R10, [DWORD frame_disp!(DWORD stack_check_k) + rbp]
            ; jb =>high_stack_mode_switch
            ; =>enter_callee
            ; mov R10, [BYTE frame_disp!(stack_frame_bump) + rbp]
            ; add R10, [rsp + 16]
            ;; debug_assert_sysv64_call_stack_alignment(out)
            // Not a `call`. With two return addresses for every BPF call, the CPU would run out of
            // space to predict returns with at half the call depth.
            ; jmp RTEMP

            ; =>high_stack_mode_switch
            ; mov R10, [DWORD frame_disp!(DWORD stack_check_k) + rbp]
            ; add [BYTE frame_disp!(stack_check) + rbp], R10
            ; sub [BYTE frame_disp!(stack_base) + rbp], R10
            ; jmp =>enter_callee

            ; =>outside
            ;; terminate(out, SIG_CALL_OUTSIDE_TEXT_SEGMENT)

            ; =>too_deep
            ;; terminate(out, SIG_CALL_DEPTH_EXCEEDED)
        );
    }

    pub(super) fn call_imm(out: &mut Asm, base: u32) -> u32 {
        let start = address(out, base, true);
        let invalid = out.new_dynamic_label();
        validate_meter(out);
        x64asm!(out
            ; movsxd rax, DWORD [RTEMP - 4]
            ; lea rax, [RTEMP + rax * 8]
            ; sub rax, [BYTE frame_disp!(text_section) + rbp]
            ; cmp rax, [BYTE frame_disp!(text_section_len) + rbp]
            ; jae =>invalid
            ;; Self::internal_call(out, Callee::CheckedOffset)

            ; =>invalid
            ;; terminate(out, SIG_INVALID_INSN)
        );
        start
    }

    pub(super) fn callx(out: &mut Asm, base: u32) -> (u32, [u32; Reg::COUNT]) {
        const STUB_SIZE: usize = 8;
        let common = out.new_dynamic_label();
        let stubs = address(out, base, true);
        let mut callx = [0; Reg::COUNT];
        for reg in Reg::ALL {
            callx[usize::from(reg.0)] = address(out, base, false);
            let stub_start = out.offset().0;
            x64asm!(out
                ; mov rax, Rq(reg)
                ; jmp =>common
                ; .align STUB_SIZE
            );
            assert_eq!(out.offset().0.checked_sub(stub_start).unwrap(), STUB_SIZE);
        }
        x64asm!(out
            ; =>common
            ;; validate_meter(out)
            ; sub rax, [BYTE frame_disp!(text_section_host_to_vm) + rbp]
            ;; Self::internal_call(out, Callee::AbsoluteAddress)
        );

        // v0 and v1 store the register in the immediate field.
        // We have to do a table dispatch based on the register number.
        let v0v1_callx = address(out, base, true);
        let invalid = out.new_dynamic_label();
        let stubs = i32::try_from(stubs as usize).expect("supports in the first 2 GiB");
        let last_register = (GPREG_MAP.len() as i32).checked_sub(1).unwrap();
        x64asm!(out
            ; mov eax, [RTEMP - 4]
            ; cmp eax, last_register
            ; ja =>invalid
            // Scale part of SIB has to be a literal. Change both lines at the same time.
            ;; const { assert!(STUB_SIZE == 8) }
            ; lea rax, [ DWORD stubs + rax * 8 ]
            ; jmp rax

            ; =>invalid
            ;; validate_meter(out)
            ;; terminate(out, SIG_INVALID_INSN)
        );
        (v0v1_callx, callx)
    }

    /// SBPFv0~v2 `CALL_IMM` for the JIT, which looks up the callee at compile time.
    ///
    /// Expects the address of the callee in `rax`, or that of the next instruction to fall back to
    /// `v0v1v2_call_imm`.
    ///
    /// Returns the address of a pointer to the code, as there is no register left to call it with.
    pub(super) fn v0v1v2_jit_call_imm(out: &mut Asm, base: u32, v0v1v2_call_imm: u32) -> u32 {
        let start = address(out, base, true);
        let unresolved = out.new_dynamic_label();
        x64asm!(out
            ; cmp rax, RTEMP
            ; je =>unresolved
            ;; validate_meter(out)
            ; sub rax, [BYTE frame_disp!(text_section) + rbp]
            ;; Self::internal_call(out, Callee::CheckedOffset)

            ; =>unresolved
            ; mov eax, DWORD v0v1v2_call_imm as i32
            ; jmp rax
            ; .align 8
        );
        let pointer = address(out, base, false);
        x64asm!(out; .u64 u64::from(start));
        pointer
    }

    pub(super) fn v0v1v2_call_imm(out: &mut Asm, base: u32) -> u32 {
        let start = address(out, base, true);
        let [not_internal, failed] = [(); 2].map(|()| out.new_dynamic_label());
        x64asm!(out
            ;; validate_meter(out)
            ;; spill_for_sysv64_call(out)
            ; mov rdi, rax
            ; mov esi, [RTEMP - 4]
            // The third argument, `remaining`.
            ;; const { assert!(RMETER == RDX) }
            ; sub RMETER, RTEMP
            ; shr RMETER, 3
            ; mov rcx, [BYTE frame_disp!(function_registry) + rbp]
            ;; debug_assert_sysv64_call_stack_alignment(out)
            ; mov rax, [BYTE frame_disp!(call_dispatcher) + rbp]
            ; call rax
            ; cmp dl, HostCallStatus::CallInternal as i8
            ; jne =>not_internal
            ; shl rax, 3
            ; add rax, [BYTE frame_disp!(text_section) + rbp]
            ;; reload_after_sysv64_call(out)
            ;; Self::internal_call(out, Callee::AbsoluteAddress)

            ; =>not_internal
            ; mov RTEMP, [ BYTE SPILL_PUSHED_RTEMP + rsp ]
            ; lea RTEMP, [RTEMP + rax * 8]
            ; mov [ BYTE SPILL_PUSHED_RMETER + rsp ], RTEMP
            ; cmp dl, HostCallStatus::Ok as i8
            ;; reload_after_sysv64_call(out)
            ; jne =>failed
            ; ret

            ; =>failed
            ;; terminate(out, SIG_PROGRAM_RESULT)
        );
        start
    }

    pub(super) fn syscall(out: &mut Asm, base: u32) -> u32 {
        let start = address(out, base, true);
        let failed = out.new_dynamic_label();
        validate_meter(out);
        spill_for_sysv64_call(out);
        x64asm!(out
            ; mov rdi, rax
            ; mov esi, [RTEMP - 4]
            // The third argument, `remaining`.
            ;; const { assert!(RMETER == RDX) }
            ; sub RMETER, RTEMP
            ; shr RMETER, 3
            ;; debug_assert_sysv64_call_stack_alignment(out)
            ; mov rax, [BYTE frame_disp!(call_dispatcher) + rbp]
            ; call rax
            // The syscall consumes the meter even if it failed.
            ; mov RTEMP, [ BYTE SPILL_PUSHED_RTEMP + rsp ]
            ; lea RTEMP, [RTEMP + rax * 8]
            ; mov [ BYTE SPILL_PUSHED_RMETER + rsp ], RTEMP
            ; cmp dl, HostCallStatus::Ok as i8
            ;; reload_after_sysv64_call(out)
            ; jne =>failed
            ; ret

            ; =>failed
            ;; terminate(out, SIG_PROGRAM_RESULT)
        );
        start
    }
}
