//! The helpers for `CALL_IMM` and `CALL_REG`: internal calls of BPF functions and syscalls.

use super::*;

/// How the callee of [`SupportingCode::internal_call`] is given in `rax`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Callee {
    /// Absolute address, not yet known to be within the text section.
    AbsoluteAddress,
    /// The relative offset in the text section, known to be within it.
    CheckedOffset,
}

impl SupportingCode {
    /// Call the BPF function given in `rax`, and return from the support.
    ///
    /// The meter must have been validated already.
    fn internal_call(out: &mut Asm, callee: Callee) {
        let [outside, too_deep, interpreted, resolved] = [(); 4].map(|()| out.new_dynamic_label());
        let insn_mask = (ebpf::INSN_SIZE as i8).checked_neg().unwrap();
        x64asm!(out
            ; sub QWORD [BYTE frame!(calls_remaining) + rbp], 1
            // `jbe` rather than `jz`, to also catch `calls_remaining` having been 0.
            ; jbe =>too_deep
        );
        if callee == Callee::AbsoluteAddress {
            x64asm!(out
                ; sub rax, [BYTE frame!(text_section) + rbp]
                ; cmp rax, [BYTE frame!(text_section_len) + rbp]
                ; jae =>outside
                ; and rax, BYTE insn_mask
            );
        }
        x64asm!(out
            // For converting the meter back once the callee returns.
            ; push RTEMP
            ; mov RTEMP, rax
            ; add rax, [BYTE frame!(text_section) + rbp]
            // Meter adjustments mirror the logic of the taken branch instruction.
            ; add RMETER, rax
            ; sub RMETER, [rsp]
            ; cmp QWORD [BYTE frame!(jit_pc_section) + rbp], 0
            ; je =>interpreted

            ; shr RTEMP, 1
            ; add RTEMP, [BYTE frame!(jit_pc_section) + rbp]
            ; mov WTEMP, [RTEMP]
            ; add RTEMP, [BYTE frame!(code) + rbp]
            ; add rax, BYTE ebpf::INSN_SIZE as i8
            ; mov [BYTE frame!(next_insn) + rbp], rax
            ; mov RINSN, [rsp + 8] // Saved by `save_rinsn`, above the `push` of `RTEMP`.
            ; jmp =>resolved

            ; =>interpreted
            ; movzx RTEMP, WORD [rax]
            // See `InterpreterGenerator::step_offset`. Rather than shifting the slot to the left by the step
            // size after the shift to the right, clear the bits below it: Intel cores run the shifts on
            // the same two ports as the branches.
            ; imul WTEMP, WTEMP, InterpreterGenerator::step_key() as i32
            ; shr WTEMP, InterpreterGenerator::STEP_OFFSET_SHIFT
            ; and WTEMP, BYTE InterpreterGenerator::STEP_OFFSET_MASK
            ; add RTEMP, [BYTE frame!(code) + rbp]
            ; add RINSN, BYTE ebpf::INSN_SIZE as i8

            ; =>resolved
            ; push R6
            ; push R7
            ; push R8
            ; push R9
            // Depending on sBPF version, `r10` can be managed by the runtime or by the guest code.
            // This code currently handles both variants at the same time, but could be split out
            // into separate implementations as a minor optimization.
            //
            // The extra push keeps the stack aligned for the call.
            ; push R10
            ; push R10
            ; add R10, [BYTE frame!(stack_frame_bump) + rbp]
            ;; debug_assert_bpf_call_stack_alignment(out)
            ; call RTEMP
            ; pop R10
            ; pop R10
            ; pop R9
            ; pop R8
            ; pop R7
            ; pop R6
            ; pop RTEMP
            // `EXIT` left the remaining budget in `RMETER`, convert back to the instruction
            // limit.
            ; add RMETER, RTEMP
            ; add QWORD [BYTE frame!(calls_remaining) + rbp], 1
            ;; restore_rinsn_and_return(out)

            ; =>outside
            ;; terminate(out, SIG_CALL_OUTSIDE_TEXT_SEGMENT)

            ; =>too_deep
            ;; terminate(out, SIG_CALL_DEPTH_EXCEEDED)
        );
    }

    pub(super) fn call_imm(out: &mut Asm) -> usize {
        let start = entry(out);
        let invalid = out.new_dynamic_label();
        save_rinsn(out);
        validate_meter(out);
        x64asm!(out
            ; movsxd rax, DWORD [RTEMP - 4]
            ; lea rax, [RTEMP + rax * 8]
            ; sub rax, [BYTE frame!(text_section) + rbp]
            ; cmp rax, [BYTE frame!(text_section_len) + rbp]
            ; jae =>invalid
            ;; Self::internal_call(out, Callee::CheckedOffset)

            ; =>invalid
            ;; terminate(out, SIG_INVALID_INSN)
        );
        start
    }

    /// Returns the offsets of [`SupportEntry::V0V1Callx`] and [`SupportEntry::Callx`].
    pub(super) fn callx(out: &mut Asm) -> (usize, usize) {
        let callx = entry(out);
        save_rinsn(out);
        x64asm!(out
            ; mov rax, [BYTE frame_operand(0) + rbp]
            ;; validate_meter(out)
            ; sub rax, rbp => Frame[-1].text_section_host_to_vm
            ;; Self::internal_call(out, Callee::AbsoluteAddress)
        );

        // v0 and v1 store the register in the immediate field.
        // We have to do a table dispatch based on the register number.
        const STUB_SIZE: usize = 8;
        let v0v1_callx = entry(out);
        let [invalid, stubs, common] = [(); 3].map(|()| out.new_dynamic_label());
        let last_register = (GPREG_MAP.len() as i32).checked_sub(1).unwrap();
        save_rinsn(out);
        x64asm!(out
            ; mov eax, [RTEMP - 4]
            ; cmp eax, last_register
            ; ja =>invalid
            ; push RTEMP
            ; lea RTEMP, [=>stubs]
            ; lea rax, [RTEMP + rax * 8]
            ; pop RTEMP
            ; jmp rax

            ; =>invalid
            ;; validate_meter(out)
            ;; terminate(out, SIG_INVALID_INSN)

            ; =>common
            ;; validate_meter(out)
            ; sub rax, rbp => Frame[-1].text_section_host_to_vm
            ;; Self::internal_call(out, Callee::AbsoluteAddress)

            ; .align 8
            ; =>stubs
        );
        for reg in Reg::ALL {
            let stub_start = out.offset().0;
            x64asm!(out
                ; mov rax, Rq(reg)
                ; jmp =>common
                ; .align 8
            );
            assert_eq!(out.offset().0.checked_sub(stub_start).unwrap(), STUB_SIZE);
        }
        (v0v1_callx, callx)
    }
}

impl SupportingCode {
    pub(super) fn v0v1v2_call_imm(out: &mut Asm) -> usize {
        let start = entry(out);
        let [not_internal, failed] = [(); 2].map(|()| out.new_dynamic_label());
        save_rinsn(out);
        x64asm!(out
            ;; validate_meter(out)
            ;; spill_for_sysv64_call(out)
            ; mov rdi, rax
            ; mov esi, [RTEMP - 4]
            // The third argument, `remaining`.
            ;; const { assert!(RMETER == RDX) }
            ; sub RMETER, RTEMP
            ; shr RMETER, 3
            ; mov rcx, rbp => Frame[-1].function_registry
            ;; debug_assert_sysv64_call_stack_alignment(out)
            ; mov rax, [BYTE frame!(call_dispatcher) + rbp]
            ; call rax
            ; cmp dl, HostCallStatus::CallInternal as i8
            ; jne =>not_internal
            ; shl rax, 3
            ; add rax, [BYTE frame!(text_section) + rbp]
            ;; reload_after_sysv64_call(out)
            ;; Self::internal_call(out, Callee::AbsoluteAddress)

            ; =>not_internal
            ; mov RTEMP, [ BYTE SPILL_PUSHED_RTEMP + rsp ]
            ; lea RTEMP, [RTEMP + rax * 8]
            ; mov [ BYTE SPILL_PUSHED_RMETER + rsp ], RTEMP
            ; cmp dl, HostCallStatus::Ok as i8
            ;; reload_after_sysv64_call(out)
            ; jne =>failed
            ;; restore_rinsn_and_return(out)

            ; =>failed
            ;; terminate(out, SIG_PROGRAM_RESULT)
        );
        start
    }

    pub(super) fn syscall(out: &mut Asm) -> usize {
        let start = entry(out);
        let failed = out.new_dynamic_label();
        save_rinsn(out);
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
            ; mov rax, [BYTE frame!(call_dispatcher) + rbp]
            ; call rax
            // The syscall consumes the meter even if it failed.
            ; mov RTEMP, [ BYTE SPILL_PUSHED_RTEMP + rsp ]
            ; lea RTEMP, [RTEMP + rax * 8]
            ; mov [ BYTE SPILL_PUSHED_RMETER + rsp ], RTEMP
            ; cmp dl, HostCallStatus::Ok as i8
            ;; reload_after_sysv64_call(out)
            ; jne =>failed
            ;; restore_rinsn_and_return(out)

            ; =>failed
            ;; terminate(out, SIG_PROGRAM_RESULT)
        );
        start
    }
}
