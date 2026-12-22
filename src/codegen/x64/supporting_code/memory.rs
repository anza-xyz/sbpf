//! The helpers for loads and stores.

use super::*;
use crate::codegen::host::AccessSize;
use crate::memory_region::AccessType;

/// Number of bytes [`push_for_sysv64_call`] pushes onto the stack.
const SYSV64_STACK_ALLOCATION: i8 = (BPF_SYSV64_CLOBBERED.count_ones() * 8) as i8;

/// The helpers for loads and stores.
pub(in crate::codegen) struct MemoryHelpers {
    translate: [[[u32; Reg::COUNT]; 4]; 2],
}

impl MemoryHelpers {
    /// Translate the guest address of a load or store to the host address, for each access type,
    /// size and register with the address.
    ///
    /// Terminates the execution if the access is not valid.
    ///
    /// Expects `RTEMP` to contain the address of the next BPF instruction.
    /// Returns the host address in `rax` and preserves `RTEMP`.
    pub(in crate::codegen) fn translate(
        &self,
        access_type: AccessType,
        size: AccessSize,
        address: Reg,
    ) -> u32 {
        self.translate[access_type_index(access_type)][size as usize][usize::from(address.0)]
    }

    pub(super) fn generate(out: &mut Asm, base: u32) -> Self {
        let mut translate = [[[0; Reg::COUNT]; 4]; 2];
        let failed = out.new_dynamic_label();
        for access_type in [AccessType::Load, AccessType::Store] {
            let a = access_type_index(access_type);
            let host = out.new_dynamic_label();
            Self::generate_translate_host(out, access_type, host, failed);
            for size in AccessSize::ALL {
                let z = size as usize;
                for address in Reg::ALL {
                    translate[a][z][usize::from(address.0)] =
                        Self::generate_translate(out, base, size, address, host);
                }
            }
        }
        x64asm!(out
            ; =>failed
            // Running out of budget takes precedence over the memory error.
            ;; validate_meter(out)
            ;; terminate(out, SIG_PROGRAM_RESULT)
        );
        Self { translate }
    }

    /// The translation of access to `size` bytes at `address` plus offset, see [`Self::translate`].
    ///
    /// Computes the guest address and leaves the rest to `host`, see
    /// [`Self::generate_translate_host`].
    fn generate_translate(
        out: &mut Asm,
        base: u32,
        size: AccessSize,
        address: Reg,
        host: DynamicLabel,
    ) -> u32 {
        let start = super::address(out, base, true);
        let len = i32::try_from(size.len()).unwrap();
        x64asm!(out
            // Need room for the address; and nobody will miss meter here!
            ;; const { assert!(RMETER == RDX) }
            ; push rdx
            ; movsx rdx, WORD [RTEMP - 6]
            ; add rdx, Rq(address)                                       // rdx = vm_addr
            // Makes up `MeterSlots` together with the `RMETER` pushed above.
            ;; const { assert!(RTEMP == RCX) }
            ; push rcx
            ; mov ecx, len
            ; jmp =>host
        );
        start
    }

    /// The translation of the guest address in `rdx` for an access of `rcx` bytes by the host
    /// (see [`host::translate_load`]), at `start`. Terminates the execution by jumping to `failed`
    /// if the access is not allowed.
    ///
    /// Expects [`host::MeterSlots`] on the top of the stack: `RMETER` pushed before `RTEMP`.
    fn generate_translate_host(
        out: &mut Asm,
        access_type: AccessType,
        start: DynamicLabel,
        failed: DynamicLabel,
    ) {
        let host_function_disp = match access_type {
            AccessType::Load => frame_disp!(DWORD translate_load),
            AccessType::Store => frame_disp!(DWORD translate_store),
        };
        x64asm!(out
            ; .align 16
            ; =>start
            ;; push_for_sysv64_call(out)
            ; mov rdi, [BYTE frame_disp!(memory) + rbp]
            ; lea rsi, [BYTE SYSV64_STACK_ALLOCATION + rsp]
            ; mov r8, [BYTE frame_disp!(vm) + rbp]
            ;; debug_assert_sysv64_call_stack_alignment(out)
            ; call QWORD [DWORD host_function_disp + rbp]
            ; cmp dl, HostCallStatus::Ok as i8
            ;; pop_after_sysv64_call(out)
            ; pop rcx
            ; pop rdx
            ; jne =>failed
            ; ret
        );
    }
}

fn access_type_index(access_type: AccessType) -> usize {
    match access_type {
        AccessType::Load => 0,
        AccessType::Store => 1,
    }
}
