//! The helpers for signed division and remainder.

use super::*;

/// The result of the division that a helper produces.
#[derive(Clone, Copy)]
pub(in crate::codegen) enum DivOp {
    Div,
    Mod,
}

/// The width of the operands of a division.
#[derive(Clone, Copy)]
pub(in crate::codegen) enum Width {
    W32,
    W64,
}

/// The helpers for the signed division operations.
///
/// These expect the dividend in `rax`, the divisor in `rcx`, and `RTEMP` and then `RMETER` pushed
/// onto the stack before the call. They return the result in `rax`, and clobber `rdx`.
/// See `invoke_divide`.
pub(in crate::codegen) struct DivideHelpers {
    /// One version for each operation and width, if the SBPF version has `enable_pqr`.
    signed: Option<[[u32; 2]; 2]>,
}

impl DivideHelpers {
    /// The signed division or remainder.
    ///
    /// Terminates the execution if the divisor is zero or the result overflows.
    pub(in crate::codegen) fn get_signed(&self, op: DivOp, width: Width) -> u32 {
        self.signed.expect("signed division requires `enable_pqr`")[op as usize][width as usize]
    }

    pub(super) fn generate<G: Generator + ?Sized>(out: &mut G) -> Self {
        if !out.version().enable_pqr() {
            return Self { signed: None };
        }
        let mut signed = [[0; 2]; 2];
        let [zero, overflow] = std::array::from_fn(|_| out.new_dynamic_label());
        for op in [DivOp::Div, DivOp::Mod] {
            for width in [Width::W32, Width::W64] {
                signed[op as usize][width as usize] = entry(out);
                Self::signed_div_rem(out, op, width, zero, overflow);
            }
        }
        for (label, code) in [(zero, SIG_DIVIDE_BY_ZERO), (overflow, SIG_DIVIDE_OVERFLOW)] {
            x64asm!(out
                ; =>label
                ; mov RMETER, [rsp + 8]
                ; mov RTEMP, [rsp + 16]
                ;; bpf_validate_meter(out)
                ;; terminate(out, code)
            );
        }
        Self {
            signed: Some(signed),
        }
    }

    /// Jumps to `zero` if the divisor is zero and to `overflow` for `_::MIN / -1`.
    fn signed_div_rem<G: Generator + ?Sized>(
        out: &mut G,
        op: DivOp,
        width: Width,
        zero: DynamicLabel,
        overflow: DynamicLabel,
    ) {
        let divide = out.new_dynamic_label();
        match width {
            Width::W64 => x64asm!(out
                ; test rcx, rcx
                ; jz =>zero
                ; cmp rcx, -1
                ; jne =>divide
                ; cmp rax, 1
                ; jo =>overflow
                ; =>divide
                ; cqo
                ; idiv rcx
            ),
            Width::W32 => x64asm!(out
                ; test ecx, ecx
                ; jz =>zero
                ; cmp ecx, -1
                ; jne =>divide
                ; cmp eax, 1
                ; jo =>overflow
                ; =>divide
                ; cdq
                ; idiv ecx
            ),
        }
        Self::return_result(out, op);
    }

    /// Return the quotient in `rax` or the remainder in `rdx`.
    fn return_result<G: Generator + ?Sized>(out: &mut G, op: DivOp) {
        match op {
            DivOp::Div => {}
            DivOp::Mod => x64asm!(out; mov rax, rdx),
        }
        x64asm!(out; ret);
    }
}
