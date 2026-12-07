//! The x86_64 backend.

use super::generate::{Generator, Reg};
use super::{SIG_EXCEEDED_MAX_INSTRUCTIONS, SIG_EXECUTION_OVERRUN};
use crate::ebpf;
use crate::memory_management::Mapping;
use std::convert::TryFrom;

/// The relocations of `dynasm` for x86_64.
pub(super) type Relocation = dynasmrt::x64::X64Relocation;

const RAX: u8 = 0;

const RCX: u8 = 1;

const RDX: u8 = 2;

const RBX: u8 = 3;

const RSI: u8 = 6;

const RDI: u8 = 7;

const R8: u8 = 8;

const R9: u8 = 9;

const R10: u8 = 10;

const R11: u8 = 11;

const R12: u8 = 12;

const R13: u8 = 13;

const R14: u8 = 14;

const R15: u8 = 15;

// Internal registers. Keep in sync with the `.alias`es in `x64asm!`.
const RTEMP: u8 = RCX;

const RMETER: u8 = RDX;

/// Mapping from a numbered eBPF register to an x64 one: r0 = rsi, r1 = rdi, etc.
///
/// Keep in sync with the `.alias`es in `x64asm!`, where `R0`..`R10` name the BPF registers.
const GPREG_MAP: [u8; Reg::COUNT] = [
    RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15,
    // r10 is read-only (unless the version has the programs bump the stack frame themselves) and
    // could be special-cased to free up a host register, but instructions using it must not get
    // much slower or larger, as they would become an obvious target for resource exhaustion.
    RBX,
];

impl From<Reg> for u8 {
    /// Machine register for the BPF register.
    fn from(reg: Reg) -> u8 {
        GPREG_MAP[reg.0 as usize]
    }
}

macro_rules! x64asm {
    ($output: expr; $($tts:tt)*) => { x64asm!(@munch {$output; [] []} ; $($tts)*) };
    (@munch {$output:expr; [$($acc:tt)*] [$($curr:tt)*]}) => {{
        #![allow(clippy::neg_multiply, clippy::useless_conversion)]
        dynasm::dynasm!($output
            ; .arch x64
            // BPF registers (see `GPREG_MAP`.)
            ; .alias R0, rsi
            ; .alias R1, rdi
            ; .alias R2, r8
            ; .alias R3, r9
            ; .alias R4, r10
            ; .alias R5, r11
            ; .alias R6, r12
            ; .alias R7, r13
            ; .alias R8, r14
            ; .alias R9, r15
            ; .alias R10, rbx
            // Internal registers.
            ; .alias RINSN, rax
            ; .alias RTEMP, rcx
            ; .alias WTEMP, ecx
            ; .alias RMETER, rdx
            $($acc)* $($curr)*
        )
    }};

    // replace ALU_SRC32(src) operand with either the source register for ALU instructions using
    // source register operand, or an immediate fetch for `_IMM` ALU instructions.
    (@munch {$output:expr; [$($acc:tt)*] [$($curr:tt)*]} ALU_SRC32($src:expr) $($rest:tt)*) => {
        x64asm!(@munch {$output; [ $($acc)* ] [ ; if ($output.opcode().op() & ebpf::BPF_X) == ebpf::BPF_X {
            x64asm!(@munch {$output; [;] [$($curr)*]} Rd($src))
          } else {
            x64asm!(@munch {$output; [;] [$($curr)*]} DWORD REL32_IMM)
          }
        ]} $($rest)*)
    };

    (@munch {$output:expr; [$($acc:tt)*] [$($curr:tt)*]} REL32_IMM $($rest:tt)*) => {
        x64asm!(@munch {$output; [ $($acc)* ] [
            $($curr)* [ DWORD -4i32 + RINSN ] ;; $output.template_reloc(TemplateRelocationKind::InsnOffset, -4, 4, 0, ABSOLUTE_DWORD)
        ]} $($rest)*)
    };

    (@munch {$output:expr; [$($acc:tt)*] [$($curr:tt)*]} REL32_OFF $($rest:tt)*) => {
        x64asm!(@munch {$output; [ $($acc)* ] [
            $($curr)* [ DWORD -6i32 + RINSN ] ;; $output.template_reloc(TemplateRelocationKind::InsnOffset, -6, 4, 0, ABSOLUTE_DWORD)
        ]} $($rest)*)
    };

    (@munch {$output:expr; [$($acc:tt)*] [$($curr:tt)*]} ; $($rest:tt)*) => {{
        x64asm!(@munch {$output; [$($acc)* $($curr)* ;] []} $($rest)*)
    }};
    (@munch {$output:expr; [$($acc:tt)*] [$($curr:tt)*]} $tok:tt $($rest:tt)*) => {{
        x64asm!(@munch {$output; [$($acc)*] [$($curr)* $tok]} $($rest)* )
    }};
}

/// The displacement from `rbp` of the `field` of the [`Frame`] as `BYTE` one.
///
/// Not `rbp => Frame[BYTE -1].field`, as dynasm computes the displacement of that as an `i8`, which
/// cannot hold the size of the `Frame` if it is 128 bytes or more. The fields beyond the reach of a
/// byte displacement have to be accessed as `rbp => Frame[-1].field` (see [`Frame`].)
macro_rules! frame {
    ($field:ident) => {
        $crate::codegen::x64::frame_displacement(std::mem::offset_of!(Frame, $field))
    };
}

/// See [`frame!`].
///
/// # Panics
///
/// If the displacement does not fit in a byte, which guest code templates rely on.
fn frame_displacement(field_offset: usize) -> i8 {
    let displacement = field_offset.wrapping_sub(std::mem::size_of::<Frame>()) as isize;
    i8::try_from(displacement).expect("the frame field is out of reach of a byte displacement")
}

/// The displacement from `rbp` of [`Frame::operands`] `index`, see [`frame!`].
fn frame_operand(index: usize) -> i8 {
    let offset = std::mem::offset_of!(Frame, operands);
    frame_displacement(offset.checked_add(index.checked_mul(8).unwrap()).unwrap())
}

mod entry;
mod insn;
mod relocation;
pub(super) mod supporting_code;

pub(super) use entry::enter;
use entry::Frame;
pub(super) use insn::{
    aux_template, bpf_insn, interpreter_dispatch, interpreter_jump, interpreter_taken_branch,
    island, jit_taken_branch,
};
pub(super) use relocation::{
    TemplateRelocation, TemplateRelocationKind, MAX_JIT_TEMPLATE_SIZE, MAX_RELOCATIONS,
};
pub(super) use supporting_code::{SupportEntries, SupportEntry, SupportingCode};

/// Declare a function or a function pointer type with the ABI of the host functions that the
/// generated code calls.
macro_rules! host_abi {
    (fn ($($args:tt)*) -> $ret:ty) => { extern "sysv64" fn($($args)*) -> $ret };
    ($(#[$attr:meta])* $vis:vis fn $($rest:tt)*) => {
        $(#[$attr])* $vis extern "sysv64" fn $($rest)*
    };
}
pub(super) use host_abi;

/// The JIT output gets an island at most this many bytes apart.
pub(super) const ISLAND_INTERVAL: usize = 1 << 30;

/// The JIT output gets a copy of the [`SupportingCode`] at most this many bytes apart, so that the
/// relative `call`s to it reach.
pub(super) const SUPPORTS_INTERVAL: usize = 1 << 30;

/// The alignment of the copies of the [`SupportingCode`].
pub(super) const SUPPORTS_ALIGNMENT: usize = 16;

/// The entries of an island.
///
/// The templates refer to the entries of the latest island by the global labels of
/// [`Self::of_global`].
// Named after the global labels.
#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy, Debug)]
pub(super) enum IslandEntry {
    /// For `pc_section` entries that are not valid jump targets (e.g. the second halves of 16
    /// byte instructions.)
    ///
    /// Unlike the other entries this one is not referred to by a global label.
    InvalidCallTarget,
    /// Terminate for an invalid instruction.
    SigInvalidInsn,
    /// Terminate as the instruction meter is exceeded.
    SigMeterExceeded,
    /// Terminate as the instruction meter is exceeded if `RINSN` is at or past `RMETER`, and
    /// otherwise as the execution ran past the end of the text section, for the interpreter, which
    /// has no code after the last instruction to catch it. `RINSN` points at where the next
    /// instruction would be.
    SigExceededOrOverrun,
}

impl IslandEntry {
    pub(super) const COUNT: usize = 4;

    /// The entry that the global label `name` refers to.
    pub(super) fn of_global(name: &str) -> Option<Self> {
        match name {
            "sig_invalid_insn" => Some(Self::SigInvalidInsn),
            "sig_meter_exceeded" => Some(Self::SigMeterExceeded),
            "sig_exceeded_or_overrun" => Some(Self::SigExceededOrOverrun),
            _ => None,
        }
    }
}

/// The offsets of the entries from the start of an island.
pub(super) type IslandEntries = [usize; IslandEntry::COUNT];

/// Map `len` bytes for the interpreter steps, which address themselves with 32-bit absolute
/// addresses.
pub(super) fn map_interpreter(len: usize) -> Mapping {
    Mapping::sub2g(len)
}

/// The interpreter steps are 64 bytes, a cache line, or 128 with the calls of the tracer.
pub(super) const INTERPRETER_STEP_SIZE_LOG2: u8 = if cfg!(feature = "tracer") { 7 } else { 6 };

/// `int3`, to fill the unused space of the interpreter steps.
pub(super) const TRAP_FILL: u8 = 0xcc;

/// The encoding of an absolute 32-bit relocation, for `Generator::template_reloc`.
const ABSOLUTE_DWORD: u8 = 0xc2;

/// The encoding of a relative 32-bit relocation, for `Generator::support_reloc`.
const RELATIVE_DWORD: u8 = 0x02;
