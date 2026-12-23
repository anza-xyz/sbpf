//! The helpers for loads and stores.

use super::*;
use crate::codegen::host::AccessSize;
use crate::memory_region::{AccessType, MappingHeader, MemoryRegion};

/// Number of bytes [`push_for_sysv64_call`] pushes onto the stack.
const SYSV64_STACK_ALLOCATION: i8 = (BPF_SYSV64_CLOBBERED.count_ones() * 8) as i8;

/// The offset of [`MappingHeader::aligned_addr_end`] from address in `Frame::memory_regions`.
const ALIGNED_ADDR_END: i32 = match (std::mem::offset_of!(MappingHeader, aligned_addr_end) as i32)
    .checked_sub(MappingHeader::LAYOUT.size() as i32)
{
    Some(offset) => offset,
    None => panic!(),
};

/// log2 of the size of the slots of the aligned regions.
//
// FIXME: this eventually should be dependent on SBPFVersion to allow for smaller ABIv2 aligned
// regions.
const SLOT_BITS: u8 = {
    // The offset in a slot is masked with a 32-bit immediate.
    assert!(0 < ebpf::VIRTUAL_ADDRESS_BITS && ebpf::VIRTUAL_ADDRESS_BITS <= 32);
    ebpf::VIRTUAL_ADDRESS_BITS as u8
};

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
            let misses = AccessSize::ALL.map(|size| {
                let miss = out.new_dynamic_label();
                let len = i32::try_from(size.len()).unwrap();
                x64asm!(out
                    ; .align 8
                    ; =>miss
                    ;; const { assert!(RTEMP == RCX) }
                    // With `RMETER` pushed by `generate_translate` makes up `MeterSlots`.
                    ; push rcx
                    ; mov ecx, len
                    ; jmp BYTE =>host
                );
                miss
            });
            Self::generate_translate_host(out, access_type, host, failed);
            for size in AccessSize::ALL {
                let z = size as usize;
                let miss = misses[z];
                for address in Reg::ALL {
                    translate[a][z][usize::from(address.0)] = Self::generate_translate(
                        out,
                        base,
                        access_type,
                        size,
                        address,
                        SLOT_BITS,
                        miss,
                    );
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
    /// The aligned regions are looked up inline.
    fn generate_translate(
        out: &mut Asm,
        base: u32,
        access_type: AccessType,
        size: AccessSize,
        address: Reg,
        slot_bits: u8,
        miss: DynamicLabel,
    ) -> u32 {
        let start = super::address(out, base, true);
        let restore = out.new_dynamic_label();
        let len = i8::try_from(size.len()).unwrap();
        let field = |offset: usize| i8::try_from(offset).unwrap();
        let bound = field(match access_type {
            AccessType::Load => std::mem::offset_of!(MemoryRegion, len),
            AccessType::Store => std::mem::offset_of!(MemoryRegion, mutable_len),
        });
        let aligned_addr_end = i8::try_from(ALIGNED_ADDR_END).unwrap();
        assert!(0 < slot_bits && slot_bits <= 32);
        let offset_mask = u32::MAX.wrapping_shr(32u32.wrapping_sub(u32::from(slot_bits))) as i32;
        x64asm!(out
            // Need room for the address; and nobody will miss meter here!
            ;; const { assert!(RMETER == RDX) }
            ; push rdx
            ; movsx rdx, WORD [RTEMP - 6]
            ; add rdx, Rq(address)                                       // rdx = vm_addr
            ; mov rax, [BYTE frame_disp!(memory_regions) + rbp]
            ; cmp rdx, [BYTE aligned_addr_end + rax]
            ; jae =>miss
            ; mov rax, rdx
            ; shr rax, slot_bits as i8
            ; imul rax, rax, std::mem::size_of::<MemoryRegion>() as i32
            ; add rax, [BYTE frame_disp!(memory_regions) + rbp]          // rax = slot MemoryRegion
            ; and edx, offset_mask
            ; add rdx, BYTE len
            ; cmp rdx, [BYTE bound + rax]
            ; ja =>restore
            ; sub rdx, BYTE len
            ; mov rax, [BYTE field(std::mem::offset_of!(MemoryRegion, host_addr)) + rax]
            ; add rax, rdx
            ; pop rdx
            ; ret

            ; =>restore
            ; sub rdx, BYTE len
            ; add rdx, [BYTE field(std::mem::offset_of!(MemoryRegion, vm_addr)) + rax]
            ; jmp =>miss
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
            ; mov rdi, [BYTE frame_disp!(memory_regions) + rbp]
            ; lea rsi, [BYTE SYSV64_STACK_ALLOCATION + rsp]
            ; mov r8, [BYTE frame_disp!(vm) + rbp]
            ;; debug_assert_sysv64_call_stack_alignment(out)
            ; mov rax, [DWORD host_function_disp + rbp]
            ; call rax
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
