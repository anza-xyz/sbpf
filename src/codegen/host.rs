//! The host functions that the generated code calls.

use super::arch::host_abi;
use super::generate::Reg;
use crate::aligned_memory::Pod;
use crate::ebpf;
use crate::error::{EbpfError, ProgramResult};
use crate::memory_region::MemoryMapping;
use crate::program::{BuiltinFunction, FunctionRegistry, SBPFVersion};
use crate::vm::{ContextObject, EbpfVm};

/// Returned by the host functions, in two registers.
#[repr(C)]
pub(super) struct HostCallResult {
    pub(super) value: u64,
    pub(super) status: HostCallStatus,
}

#[repr(u8)]
pub(super) enum HostCallStatus {
    Ok = 0,
    /// Error has been stored in `vm.program_result`.
    Failed = 1,
    /// SBPFv0~v2 `CALL_IMM` is an internal call to the pc in `value`, see `dispatch_call`.
    CallInternal = 2,
}

impl HostCallResult {
    /// Failure with the error (if any) already in place.
    fn failed() -> Self {
        Self {
            value: 0,
            status: HostCallStatus::Failed,
        }
    }

    /// The outcome that `vm.program_result` has been set to.
    fn of_program_result<C: ContextObject>(vm: &mut EbpfVm<C>) -> Self {
        match vm.program_result {
            ProgramResult::Ok(value) => Self {
                value,
                status: HostCallStatus::Ok,
            },
            ProgramResult::Err(_) => Self::failed(),
        }
    }
}

/// The address of the function to call for `CALL_IMM`, given the version.
pub(super) fn call_dispatcher<C: ContextObject>(version: SBPFVersion) -> *const u8 {
    if version.static_syscalls() {
        dispatch_syscall::<C> as *const u8
    } else {
        dispatch_call::<C> as *const u8
    }
}

host_abi! {
    /// sBPFv0~v2 `CALL_IMM`.
    fn dispatch_call<C: ContextObject>(
        vm: &mut EbpfVm<C>,
        key: u32,
        remaining: u64,
        internal_functions: &FunctionRegistry<usize>,
    ) -> HostCallResult {
        match vm.loader.get_function_registry().lookup_by_key(key) {
            Some((_, (function, _))) => invoke_syscall(vm, function, remaining),
            None => match internal_functions.lookup_by_key(key) {
                Some((_, target_pc)) => HostCallResult {
                    value: target_pc as u64,
                    status: HostCallStatus::CallInternal,
                },
                None => unsupported_syscall(vm, remaining),
            },
        }
    }
}

host_abi! {
    fn dispatch_syscall<C: ContextObject>(
        vm: &mut EbpfVm<C>,
        key: u32,
        remaining: u64,
    ) -> HostCallResult {
        // TODO: avoid the hashmap lookup on every syscall. Programs only ever run against a
        // handful of syscall sets, which could get dedicated interpreter/JIT variants with the
        // functions resolved ahead of time.
        match vm.loader.get_function_registry().lookup_by_key(key) {
            Some((_, (function, _))) => invoke_syscall(vm, function, remaining),
            None => unsupported_syscall(vm, remaining),
        }
    }
}

fn unsupported_syscall<C: ContextObject>(vm: &mut EbpfVm<C>, remaining: u64) -> HostCallResult {
    vm.program_result = ProgramResult::Err(EbpfError::UnsupportedInstruction);
    HostCallResult {
        value: remaining,
        status: HostCallStatus::Failed,
    }
}

fn invoke_syscall<C: ContextObject>(
    vm: &mut EbpfVm<C>,
    function: BuiltinFunction<C>,
    remaining: u64,
) -> HostCallResult {
    // `invoke_function` consumes `due_insn_count` from the budget and updates
    // `previous_instruction_meter` with the remainder.
    vm.due_insn_count = vm.previous_instruction_meter.saturating_sub(remaining);
    vm.invoke_function(function);
    let status = match vm.program_result {
        ProgramResult::Ok(result) => {
            vm.registers[0] = result;
            HostCallStatus::Ok
        }
        ProgramResult::Err(_) => HostCallStatus::Failed,
    };
    HostCallResult {
        value: vm.previous_instruction_meter,
        status,
    }
}

#[cfg(feature = "tracer")]
host_abi! {
    pub(super) fn push_register_trace(
        vm: &mut EbpfVm<crate::static_analysis::DummyContextObject>,
    ) {
        vm.register_trace.push(vm.registers);
    }
}

/// For addressing `EbpfVm` fields regardless of the context object.
pub(super) type Vm = EbpfVm<'static, crate::static_analysis::DummyContextObject>;

/// Offset of the slot for `reg` in [`EbpfVm::registers`].
pub(super) const fn register_slot(reg: Reg) -> usize {
    std::mem::offset_of!(Vm, registers).wrapping_add((reg.0 as usize).wrapping_mul(8))
}

/// Offset of the slot for the pc in [`EbpfVm::registers`].
#[cfg(feature = "tracer")]
pub(super) const PC_SLOT: usize = register_slot(Reg(Reg::COUNT as u8));

/// The size of a memory access.
#[derive(Clone, Copy)]
pub(super) enum AccessSize {
    B,
    H,
    W,
    DW,
}

impl AccessSize {
    pub(super) const ALL: [Self; 4] = [Self::B, Self::H, Self::W, Self::DW];

    /// The size of the access done by the load or store with the opcode `op`.
    pub(super) fn of(op: u8) -> Self {
        match op & ebpf::BPF_SIZE_MASK {
            ebpf::BPF_B => Self::B,
            ebpf::BPF_H => Self::H,
            ebpf::BPF_W => Self::W,
            ebpf::BPF_DW => Self::DW,
            _ => unreachable!(),
        }
    }

    /// Size of a sBPFv2 load/store opcode.
    pub(super) fn of_v2_opcode(op: u8) -> Self {
        match op & (ebpf::BPF_1B | ebpf::BPF_2B | ebpf::BPF_4B | ebpf::BPF_8B) {
            ebpf::BPF_1B => Self::B,
            ebpf::BPF_2B => Self::H,
            ebpf::BPF_4B => Self::W,
            ebpf::BPF_8B => Self::DW,
            _ => unreachable!(),
        }
    }

    /// Offset of the function for this access size in [`MemoryFunctions`] for loads.
    pub(super) fn load_offset(self) -> usize {
        std::mem::offset_of!(MemoryFunctions<DummyContextObject>, load)
            .wrapping_add((self as usize).wrapping_mul(8))
    }

    /// Likewise for stores.
    pub(super) fn store_offset(self) -> usize {
        std::mem::offset_of!(MemoryFunctions<DummyContextObject>, store)
            .wrapping_add((self as usize).wrapping_mul(8))
    }
}

type DummyContextObject = crate::static_analysis::DummyContextObject;

/// The second attempts of the loads and stores, for when the first one (see [`FirstAttempts`])
/// fails, as the access violation handler depends on the [`ContextObject`].
#[repr(C)]
pub(super) struct MemoryFunctions<C: ContextObject> {
    load: [host_abi!(fn(&mut EbpfVm<C>, u64, &mut MeterSlots) -> HostCallResult); 4],
    store: [host_abi!(fn(&mut EbpfVm<C>, u64, u64, &mut MeterSlots) -> HostCallStatus); 4],
}

impl<C: ContextObject> MemoryFunctions<C> {
    const FUNCTIONS: Self = Self {
        load: [
            load_slow::<u8, C>,
            load_slow::<u16, C>,
            load_slow::<u32, C>,
            load_slow::<u64, C>,
        ],
        store: [
            store_slow::<u8, C>,
            store_slow::<u16, C>,
            store_slow::<u32, C>,
            store_slow::<u64, C>,
        ],
    };

    /// The address of the table of functions.
    pub(super) fn get() -> *const u8 {
        const { (&Self::FUNCTIONS as *const Self).cast::<u8>() }
    }
}

/// The instruction meter registers, spilled to memory for the memory functions.
#[repr(C)]
pub(super) struct MeterSlots {
    meter: u64,
    next_insn: u64,
}

impl MeterSlots {
    /// The offset of the spilled address of the next instruction.
    pub(super) const NEXT_INSN_OFFSET: usize = std::mem::offset_of!(Self, next_insn);

    /// Tell the VM how much of the budget has been used up so far, the way the interpreter would
    /// have at the start of the instruction before `next_insn`.
    ///
    /// Returns `false` if the budget was exceeded already, in which case the instruction must not
    /// execute and the VM is left as is.
    fn hand_over_to_vm<C: ContextObject>(&self, vm: &mut EbpfVm<C>) -> bool {
        if self.next_insn > self.meter {
            return false;
        }
        let remaining = self.meter.wrapping_sub(self.next_insn)
            / const { std::num::NonZeroU64::new(ebpf::INSN_SIZE as u64).unwrap() };
        vm.due_insn_count = vm.previous_instruction_meter.saturating_sub(remaining);
        true
    }

    /// Take the budget back after something has consumed from it (and updated
    /// [`EbpfVm::previous_instruction_meter`]).
    fn take_back_from_vm<C: ContextObject>(&mut self, vm: &mut EbpfVm<C>) {
        vm.due_insn_count = 0;
        self.meter = self.next_insn.wrapping_add(
            vm.previous_instruction_meter
                .wrapping_mul(ebpf::INSN_SIZE as u64),
        );
    }
}

/// The first attempts of the loads and stores, which the memory supports call directly: they do
/// not depend on the [`ContextObject`], and only get the arguments they need, so that the compiler
/// has the registers to spare to not have to save any for them.
pub(super) struct FirstAttempts;

impl FirstAttempts {
    pub(super) const LOAD: [host_abi!(fn(&mut MemoryMapping, u64) -> FirstLoad); 4] = [
        load_first_attempt::<u8>,
        load_first_attempt::<u16>,
        load_first_attempt::<u32>,
        load_first_attempt::<u64>,
    ];
    pub(super) const STORE: [host_abi!(fn(&mut MemoryMapping, u64, u64) -> bool); 4] = [
        store_first_attempt::<u8>,
        store_first_attempt::<u16>,
        store_first_attempt::<u32>,
        store_first_attempt::<u64>,
    ];
}

/// Returned by [`load_first_attempt`], in two registers.
#[repr(C)]
pub(super) struct FirstLoad {
    value: u64,
    /// Whether the load happened, and `value` is what it loaded.
    loaded: bool,
}

host_abi! {
    fn load_first_attempt<T: Pod + Into<u64>>(memory: &mut MemoryMapping, vm_addr: u64) -> FirstLoad {
        match memory.load_first_attempt::<T>(vm_addr) {
            Some(value) => FirstLoad {
                value,
                loaded: true,
            },
            None => FirstLoad {
                value: 0,
                loaded: false,
            },
        }
    }
}

host_abi! {
    /// The load for when [`load_first_attempt`] failed.
    fn load_slow<T: Pod + Into<u64>, C: ContextObject>(
        vm: &mut EbpfVm<C>,
        vm_addr: u64,
        meter: &mut MeterSlots,
    ) -> HostCallResult {
        // The access violation handler may consume from the budget, so the VM needs to know how
        // much of it has been used up so far.
        if !meter.hand_over_to_vm(vm) {
            // The budget has been exceeded. That takes precedence over the memory error.
            return HostCallResult::failed();
        }
        let encrypted_vm = vm.encrypted_host_address();
        vm.memory()
            .load_second_attempt::<T, C>(vm_addr, encrypted_vm);
        meter.take_back_from_vm(vm);
        HostCallResult::of_program_result(vm)
    }
}

/// The types that the stores are done in.
trait StoreValue: Pod {
    /// The low bits of `value`.
    fn truncate(value: u64) -> Self;
}

macro_rules! store_value {
    ($($ty:ty),*) => {$(
        impl StoreValue for $ty {
            #[inline(always)]
            fn truncate(value: u64) -> Self {
                value as $ty
            }
        }
    )*};
}

store_value!(u8, u16, u32, u64);

host_abi! {
    /// Whether the store happened.
    fn store_first_attempt<T: StoreValue>(memory: &mut MemoryMapping, vm_addr: u64, value: u64) -> bool {
        memory.store_first_attempt::<T>(T::truncate(value), vm_addr)
    }
}

host_abi! {
    /// The store for when [`store_first_attempt`] failed.
    ///
    /// Returns just the status, as there is no result.
    fn store_slow<T: StoreValue, C: ContextObject>(
        vm: &mut EbpfVm<C>,
        vm_addr: u64,
        value: u64,
        meter: &mut MeterSlots,
    ) -> HostCallStatus {
        if !meter.hand_over_to_vm(vm) {
            return HostCallStatus::Failed;
        }
        let encrypted_vm = vm.encrypted_host_address();
        vm.memory()
            .store_second_attempt::<T, C>(T::truncate(value), vm_addr, encrypted_vm);
        meter.take_back_from_vm(vm);
        HostCallResult::of_program_result(vm).status
    }
}
