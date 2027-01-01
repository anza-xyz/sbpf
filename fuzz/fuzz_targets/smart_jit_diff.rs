#![no_main]

use libfuzzer_sys::fuzz_target;

use grammar_aware::*;
use solana_sbpf::{
    create_vm,
    elf::Executable,
    insn_builder::{Instruction, IntoBytes},
    program::FunctionRegistry,
    test_utils::TestContextObject,
    verifier::{RequisiteVerifier, Verifier},
    vm::{CallFrame, ExecutionMode},
};

use crate::common::{ConfigTemplate, InputRegion, loader_with_syscalls, map_input_regions};

mod common;
mod grammar_aware;

#[derive(arbitrary::Arbitrary, Debug)]
struct FuzzData {
    template: ConfigTemplate,
    append_exit: bool,
    exit_dst: u8,
    exit_src: u8,
    exit_off: i16,
    exit_imm: i64,
    prog: FuzzProgram,
    inputs: Vec<InputRegion>,
}

fuzz_target!(|data: FuzzData| {
    let sbpf_version = data.template.sbpf_version;
    let mut prog = make_program(&data.prog, sbpf_version);
    if data.append_exit {
        prog.exit()
            .set_dst(data.exit_dst)
            .set_src(data.exit_src)
            .set_off(data.exit_off)
            .set_imm(data.exit_imm)
            .push();
    }
    let config = solana_sbpf::vm::Config::from(data.template);
    let function_registry = FunctionRegistry::default();

    if RequisiteVerifier::verify(prog.into_bytes(), sbpf_version, &config, &function_registry)
        .is_err()
    {
        // verify please
        return;
    }

    #[allow(unused_mut)]
    let mut executable = Executable::<TestContextObject>::from_text_bytes(
        prog.into_bytes(),
        std::sync::Arc::new(loader_with_syscalls(config)),
        sbpf_version,
        function_registry,
    )
    .unwrap();
    let mut interp_inputs = data.inputs.clone();
    let mut interp_context_object = TestContextObject::new(1 << 16);
    let interp_regions = map_input_regions(&mut interp_inputs, sbpf_version);
    create_vm!(
        interp_vm,
        &executable,
        &mut interp_context_object,
        interp_stack,
        interp_heap,
        interp_regions
    );
    let mut interp_call_frames = vec![CallFrame::default(); executable.get_config().max_call_depth];
    #[allow(unused)]
    let (_interp_ins_count, interp_res) = interp_vm.execute_program(
        &executable,
        &mut ExecutionMode::Interpreted,
        &mut interp_call_frames,
    );
    #[allow(unused)]
    let interp_final_pc = interp_vm.registers[11];

    #[cfg(all(not(target_os = "windows"), target_arch = "x86_64"))]
    for (name, compile, mut mode) in [
        (
            "jit",
            Executable::jit_compile as fn(&Executable<_>) -> _,
            ExecutionMode::Jit,
        ),
        ("parrot jit", Executable::parrot_compile, ExecutionMode::Jit),
        (
            "parrot interpreted",
            |_: &Executable<_>| Ok(()),
            ExecutionMode::ParrotInterpreted,
        ),
    ] {
        if compile(&executable).is_ok() {
            let mut jit_inputs = data.inputs.clone();
            let mut jit_context_object = TestContextObject::new(1 << 16);
            let jit_regions = map_input_regions(&mut jit_inputs, sbpf_version);
            create_vm!(
                jit_vm,
                &executable,
                &mut jit_context_object,
                jit_stack,
                jit_heap,
                jit_regions
            );
            let (_jit_ins_count, jit_res) = jit_vm.execute_program(&executable, &mut mode, &mut []);
            let jit_final_pc = jit_vm.registers[11];
            if format!("{:?}", interp_res) != format!("{:?}", jit_res) {
                panic!("[{name}] Expected {:?}, but got {:?}", interp_res, jit_res);
            }
            if interp_res.is_ok() {
                // we know jit res must be ok if interp res is by this point
                if interp_context_object.remaining != jit_context_object.remaining {
                    panic!(
                        "[{name}] Expected {} insts remaining, but got {}",
                        interp_context_object.remaining, jit_context_object.remaining
                    );
                }
                if interp_inputs != jit_inputs {
                    panic!(
                        "[{name}] Expected different memory. From interpreter: {:?}\nFrom JIT: {:?}",
                        interp_inputs, jit_inputs
                    );
                }

                if interp_stack != jit_stack {
                    panic!(
                        "[{name}] Expected different stack. From interpreter: {:?}\nFrom JIT: {:?}",
                        interp_stack, jit_stack
                    );
                }

                if interp_heap != jit_heap {
                    panic!(
                        "[{name}] Expected different heap. From interpreter: {:?}\nFrom JIT: {:?}",
                        interp_heap, jit_heap
                    );
                }
            }
            if interp_final_pc != jit_final_pc {
                panic!(
                    "[{name}] Expected final PC {}, but got {}",
                    interp_final_pc, jit_final_pc
                );
            }
        } else {
            #[cfg(all(not(target_os = "windows"), target_arch = "x86_64"))]
            panic!(
                "[{}] JIT compilation failed for program that passed verification",
                name
            );
        }
    }
});
