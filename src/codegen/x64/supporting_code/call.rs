//! The helpers for `CALL_IMM` and `CALL_REG`: internal calls of BPF functions and syscalls.

use super::*;

#[derive(Clone, Copy)]
enum Callee {
    /// Absolute address, not yet known to be within the text section.
    AbsoluteAddress,
    /// The relative offset in the text section.
    ///
    /// Known to be within it only for the versions with `static_syscalls`. Otherwise the offset
    /// must be verified to be in bounds (either at runtime or as a verification pass.)
    Offset,
}

impl SupportingCode {
    /// Call the BPF function given in `rax`.
    ///
    /// The meter must have been validated already.
    fn internal_call<G: Generator + ?Sized>(out: &mut G, callee: Callee) {
        let version = out.version();
        let [outside, too_deep, interpreted, resolved, high_stack_mode_switch, post_call] =
            std::array::from_fn(|_| out.new_dynamic_label());
        let insn_mask = (ebpf::INSN_SIZE as i8).checked_neg().unwrap();
        x64asm!(out
            ; sub QWORD [BYTE frame_disp!(calls_remaining) + rbp], 1
            // `jbe` rather than `jz`, to also catch `calls_remaining` having been 0.
            ; jbe =>too_deep
            ;;  match callee {
                Callee::Offset if version.static_syscalls() => {}
                Callee::Offset => x64asm!(out
                    ; cmp rax, [BYTE frame_disp!(text_section_len) + rbp]
                    ; jae =>outside
                ),
                Callee::AbsoluteAddress => x64asm!(out
                    ; sub rax, [BYTE frame_disp!(text_section) + rbp]
                    ; cmp rax, [BYTE frame_disp!(text_section_len) + rbp]
                    ; jae =>outside
                    ; and rax, BYTE insn_mask
                ),
            }
            // For converting the meter back once the callee returns.
            ; push RTEMP
            // Meter adjustments mirror the logic of the taken branch instruction.
            ; sub RMETER, RTEMP
            ; mov RTEMP, rax
            ; add rax, [BYTE frame_disp!(text_section) + rbp]
            ; add RMETER, rax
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
            ; push R10
            ;;  if version.manual_stack_frame_bump() {
                x64asm!(out
                    // Keep the stack aligned.
                    ; push R10
                    ;; debug_assert_bpf_call_stack_alignment(out)
                    ; call RTEMP
                    ; pop R10
                );
            } else {
                x64asm!(out
                    ; push QWORD [BYTE frame_disp!(stack_check) + rbp]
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
                    ; mov R10, [BYTE frame_disp!(stack_frame_bump) + rbp]
                    ; add R10, [rsp + 8]
                    ;; debug_assert_bpf_call_stack_alignment(out)
                    ; call RTEMP
                    ; =>post_call
                    ; pop QWORD [BYTE frame_disp!(stack_check) + rbp]
                );
            }
            ; pop R10
            ; pop R9
            ; pop R8
            ; pop R7
            ; pop R6
            ; pop RTEMP
            // `EXIT` left the remaining budget in `RMETER`, convert back to the instruction
            // limit.
            ; add RMETER, RTEMP
            ; add QWORD [BYTE frame_disp!(calls_remaining) + rbp], 1
            ; ret

            ;;  if !version.manual_stack_frame_bump() {
                x64asm!(out
                    // Switch to the high mode for the duration of the call.
                    ; =>high_stack_mode_switch
                    ; mov R10, [DWORD frame_disp!(DWORD stack_check_k) + rbp]
                    ; add [BYTE frame_disp!(stack_check) + rbp], R10
                    ; sub [BYTE frame_disp!(stack_base) + rbp], R10
                    ; mov R10, [BYTE frame_disp!(stack_frame_bump) + rbp]
                    ; add R10, [rsp + 8]
                    ;; debug_assert_bpf_call_stack_alignment(out)
                    ; call RTEMP
                    ; mov R10, [DWORD frame_disp!(DWORD stack_check_k) + rbp]
                    ; add [BYTE frame_disp!(stack_base) + rbp], R10
                    ; jmp =>post_call
                );
            }

            ; =>outside
            ;; terminate(out, SIG_CALL_OUTSIDE_TEXT_SEGMENT)

            ; =>too_deep
            ;; terminate(out, SIG_CALL_DEPTH_EXCEEDED)
        );
    }

    pub(super) fn call_imm<G: Generator + ?Sized>(out: &mut G) -> u32 {
        let version = out.version();
        let start = entry(out);
        let not_internal = out.new_dynamic_label();
        bpf_validate_meter(out);
        if version.static_syscalls() {
            x64asm!(out
                ; movsxd rax, DWORD [RTEMP - 4]
                ; lea rax, [RTEMP + rax * 8]
                ; sub rax, [BYTE frame_disp!(text_section) + rbp]
                ; cmp rax, [BYTE frame_disp!(text_section_len) + rbp]
                ; jae =>not_internal
            );
        } else {
            x64asm!(out
                ;; Self::invoke_dispatcher(out)
                ; cmp dl, HostCallStatus::CallInternal as i8
                ; jne =>not_internal
                ; shl rax, 3
                ;; reload_after_sysv64_call(out)
            );
        }
        Self::internal_call(out, Callee::Offset);

        x64asm!(out
            ; =>not_internal
            ;;  if version.static_syscalls() {
                terminate(out, SIG_INVALID_INSN);
            } else {
                Self::return_from_syscall(out);
            }
        );
        start
    }

    pub(super) fn callx<G: Generator + ?Sized>(out: &mut G) -> u32 {
        let version = out.version();
        let common = out.new_dynamic_label();
        let start = entry(out);
        x64asm!(out
            ; =>common
            ;; bpf_validate_meter(out)
            ; sub rax, [BYTE frame_disp!(text_section_host_to_vm) + rbp]
            ;; Self::internal_call(out, Callee::AbsoluteAddress)
        );
        if version.callx_uses_src_reg() || version.callx_uses_dst_reg() {
            start
        } else {
            Self::callx_imm(out, common)
        }
    }

    fn callx_imm<G: Generator + ?Sized>(out: &mut G, common: DynamicLabel) -> u32 {
        // v0 and v1 store the register in the immediate field, so load the callee into `rax` with a
        // table dispatch based on the register number.
        const STUB_SIZE: usize = 8;
        let invalid = out.new_dynamic_label();
        let stubs = i32::try_from(entry(out)).unwrap();
        for reg in Reg::ALL {
            let stub_start = out.offset();
            x64asm!(out
                ; mov rax, Rq(reg)
                ; jmp =>common
                ; .align STUB_SIZE
            );
            assert_eq!(out.offset().checked_sub(stub_start).unwrap(), STUB_SIZE);
        }
        let start = entry(out);
        let last_register = (GPREG_MAP.len() as i32).checked_sub(1).unwrap();
        x64asm!(out
            ; mov eax, [RTEMP - 4]
            ; cmp eax, last_register
            ; ja =>invalid
            // Scale part of SIB has to be a literal. Change both lines at the same time.
            ;; const { assert!(STUB_SIZE == 8) }
            ; lea rax, [ DWORD stubs + rax * 8 ]
            // `stubs` is an offset from the start of the code.
            ; add rax, [BYTE frame_disp!(code) + rbp]
            ; jmp rax

            ; =>invalid
            ;; bpf_validate_meter(out)
            ;; terminate(out, SIG_INVALID_INSN)
        );
        start
    }

    /// Syscall trampoline of the versions with `static_syscalls`.
    pub(super) fn syscall<G: Generator + ?Sized>(out: &mut G) -> u32 {
        let start = entry(out);
        bpf_validate_meter(out);
        Self::invoke_dispatcher(out);
        Self::return_from_syscall(out);
        start
    }

    /// Call [`host::call_dispatcher`].
    ///
    /// `RTEMP` is expected to address the instruction conaining the call operation.
    ///
    /// Leaves the registers spilled by [`spill_for_sysv64_call`], and the result in `rax` and `dl`.
    fn invoke_dispatcher<G: Generator + ?Sized>(out: &mut G) {
        x64asm!(out
            ;; spill_for_sysv64_call(out)
            ; mov rdi, rax
            ; mov esi, [RTEMP - 4]
            // The third argument, `remaining`.
            ;; const { assert!(RMETER == RDX) }
            ; sub RMETER, RTEMP
            ; shr RMETER, 3
            ;;  if !out.version().static_syscalls() {
                x64asm!(out; mov rcx, [BYTE frame_disp!(function_registry) + rbp]);
            }
            ;; debug_assert_sysv64_call_stack_alignment(out)
            ; mov rax, [BYTE frame_disp!(call_dispatcher) + rbp]
            ; call rax
        );
    }

    /// Return to the guest after [`Self::invoke_dispatcher`] has executed a syscall, or terminate
    /// if it failed.
    fn return_from_syscall<G: Generator + ?Sized>(out: &mut G) {
        let failed = out.new_dynamic_label();
        x64asm!(out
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
    }
}
