//! The helpers for loads and stores.

use super::*;
use crate::codegen::host::AccessSize;

/// Where [`push_for_sysv64_call`] leaves the [`host::MeterSlots`] relative to `rsp`.
const METER_SLOTS_OFFSET_FROM_RSP: i8 = (BPF_SYSV64_CLOBBERED.count_ones() * 8) as i8;

/// Generate the [`SupportEntry`]s of the loads and stores.
pub(super) fn generate(out: &mut Asm, entries: &mut SupportEntries) {
    let failed = out.new_dynamic_label();
    for size in AccessSize::ALL {
        entries[SupportEntry::load(size) as usize] = generate_load(out, size, failed);
        entries[SupportEntry::store_imm(size) as usize] = generate_store(out, size, false, failed);
        entries[SupportEntry::store_reg(size) as usize] = generate_store(out, size, true, failed);
    }
    x64asm!(out
        ; =>failed
        // Running out of budget takes precedence over the memory error.
        ;; validate_meter(out)
        ;; terminate(out, SIG_PROGRAM_RESULT)
    );
}

/// Load `size` bytes into `RTEMP` from the address operand plus the offset of the instruction
/// preceding the address in `RTEMP`. Jumps to `failed` if the access fails.
fn generate_load(out: &mut Asm, size: AccessSize, failed: DynamicLabel) -> usize {
    let start = entry(out);
    let slow = out.new_dynamic_label();
    let first_attempt = host::FirstAttempts::LOAD[size as usize] as *const u8 as i64;
    let offset = i8::try_from(size.load_offset()).unwrap();
    save_rinsn(out);
    push_for_sysv64_call(out);
    x64asm!(out
        ;; vm_address(out, frame_operand(0))
        ; mov rdi, [BYTE frame!(memory) + rbp]
        ; mov rax, QWORD first_attempt
        ;; debug_assert_sysv64_call_stack_alignment(out)
        ; call rax
        ; test dl, dl
        ; jz =>slow
        ;; pop_after_sysv64_call(out)
        ; mov RTEMP, rax
        ;; restore_rinsn_and_return(out)

        ; =>slow
        ;; reload_next_insn(out)
        ;; vm_address(out, frame_operand(0))
        ; mov rdi, [BYTE frame!(vm) + rbp]
        ; lea rdx, [ BYTE METER_SLOTS_OFFSET_FROM_RSP + rsp ]
        ; mov rax, [BYTE frame!(memory_functions) + rbp]
        ; mov rax, [ BYTE offset + rax ]
        ;; debug_assert_sysv64_call_stack_alignment(out)
        ; call rax
        ; cmp dl, HostCallStatus::Ok as i8
        ;; pop_after_sysv64_call(out)
        ; jne =>failed
        ; mov RTEMP, rax
        ;; restore_rinsn_and_return(out)
    );
    start
}

/// Store `size` bytes of the value operand if `from_register` (or of the immediate), to the address
/// operand plus offset. Jumps to `failed` if the access fails.
fn generate_store(
    out: &mut Asm,
    size: AccessSize,
    from_register: bool,
    failed: DynamicLabel,
) -> usize {
    let start = entry(out);
    let slow = out.new_dynamic_label();
    let first_attempt = host::FirstAttempts::STORE[size as usize] as *const u8 as i64;
    let offset = i8::try_from(size.store_offset()).unwrap();
    let address = frame_operand(usize::from(from_register));
    // The value into `rdx`, and the address into `rsi`.
    let operands = |out: &mut Asm| {
        if from_register {
            x64asm!(out; mov rdx, [BYTE frame_operand(0) + rbp]);
        } else {
            x64asm!(out; movsxd rdx, DWORD [RTEMP - 4]);
        }
        vm_address(out, address);
    };
    // `store` checks the budget only before invoking the access violation handler, but a store
    // past the budget must not reach memory on the fast path either.
    validate_meter(out);
    save_rinsn(out);
    push_for_sysv64_call(out);
    x64asm!(out
        ;; operands(out)
        ; mov rdi, [BYTE frame!(memory) + rbp]
        ; mov rax, QWORD first_attempt
        ;; debug_assert_sysv64_call_stack_alignment(out)
        ; call rax
        ; test al, al
        ; jz =>slow
        ;; pop_after_sysv64_call(out)
        ;; restore_rinsn_and_return(out)

        ; =>slow
        ;; reload_next_insn(out)
        ;; operands(out)
        ; mov rdi, [BYTE frame!(vm) + rbp]
        // SUBTLE: `rcx` is `RTEMP`, which is not needed anymore.
        ; lea rcx, [ BYTE METER_SLOTS_OFFSET_FROM_RSP + rsp ]
        ; mov rax, [BYTE frame!(memory_functions) + rbp]
        ; mov rax, [ BYTE offset + rax ]
        ;; debug_assert_sysv64_call_stack_alignment(out)
        ; call rax
        ; cmp al, HostCallStatus::Ok as i8
        ;; pop_after_sysv64_call(out)
        ; jne =>failed
        ;; restore_rinsn_and_return(out)
    );
    start
}

/// `rsi` = the address operand at `operand` plus the offset of the instruction preceding the
/// address in `RTEMP`.
fn vm_address(out: &mut Asm, operand: i8) {
    x64asm!(out
        ; movsx rsi, WORD [RTEMP - 6]
        ; add rsi, [BYTE operand + rbp]
    );
}

/// Restore `RTEMP` from where [`push_for_sysv64_call`] saved it, after a call clobbered it.
fn reload_next_insn(out: &mut Asm) {
    let next_insn = METER_SLOTS_OFFSET_FROM_RSP
        .checked_add(i8::try_from(host::MeterSlots::NEXT_INSN_OFFSET).unwrap())
        .unwrap();
    x64asm!(out; mov RTEMP, [ BYTE next_insn + rsp ]);
}
