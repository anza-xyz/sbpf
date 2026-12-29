//! Generation of the JIT templates.

use super::{Generator, LabelRelocs, PatchFields, TemplateOpcode};
use crate::codegen::arch::{
    self, TemplateRelocation, TemplateRelocationKind, MAX_JIT_TEMPLATE_SIZE,
};
use crate::codegen::templates::{AuxTemplate, JitTemplates, TemplateBuilder};
use crate::program::SBPFVersion;
use dynasmrt::DynamicLabel;
use std::sync::LazyLock;

struct JITGenerator<'a> {
    version: SBPFVersion,
    template: TemplateBuilder<'a, MAX_JIT_TEMPLATE_SIZE>,
    /// `None` for an `AuxTemplate`.
    opcode: Option<TemplateOpcode>,
    /// Temporary relocations within the code that will be resolved before the template is
    /// finalized.
    ///
    /// Template can have further relocations after finalization, however those relocations may
    /// only be specific to the eBPF instruction being instantiated.
    relocs: LabelRelocs<arch::Relocation>,
}

impl<'a> JITGenerator<'a> {
    fn new(
        version: SBPFVersion,
        template: TemplateBuilder<'a, MAX_JIT_TEMPLATE_SIZE>,
        opcode: Option<TemplateOpcode>,
    ) -> Self {
        Self {
            version,
            template,
            opcode,
            relocs: LabelRelocs::new(),
        }
    }

    /// Generator for a BPF instruction.
    fn for_insn(
        version: SBPFVersion,
        templates: &'a mut JitTemplates<MAX_JIT_TEMPLATE_SIZE>,
        opcode: TemplateOpcode,
    ) -> Self {
        let template = templates.insn_builder(opcode);
        template.layout.extra_bpf_insns = ((crate::ebpf::opcode_size(opcode.op(), version) / 8)
            as u8)
            .checked_sub(1)
            .unwrap();
        Self::new(version, template, Some(opcode))
    }

    /// Resolve all the relocations that can be resolved without knowing the specific eBPF
    /// instruction.
    fn finalize(mut self) {
        self.relocs.resolve(self.template.code_mut(), 0);
    }
}

impl Generator for JITGenerator<'_> {
    #[track_caller]
    fn extend(&mut self, buffer: &[u8]) {
        self.template.extend(buffer);
    }

    fn offset(&self) -> usize {
        self.template.offset()
    }

    fn global_reloc(
        &mut self,
        name: &'static str,
        target_offset: isize,
        field_offset: u8,
        ref_offset: u8,
        encoding: u8,
    ) {
        let kind = TemplateRelocationKind::of_global(name);
        self.template_reloc(kind, target_offset, field_offset, ref_offset, encoding);
    }

    fn template_reloc(
        &mut self,
        kind: TemplateRelocationKind,
        target_offset: isize,
        field_offset: u8,
        ref_offset: u8,
        encoding: u8,
    ) {
        let patch = PatchFields::new(target_offset, field_offset, ref_offset, encoding);
        let relocation = TemplateRelocation::new(kind, patch, self.template.code_mut());
        self.template.add_relocation(relocation);
    }

    fn dynamic_reloc(
        &mut self,
        id: DynamicLabel,
        target_offset: isize,
        field_offset: u8,
        ref_offset: u8,
        kind: u8,
    ) {
        let patch = PatchFields::new(target_offset, field_offset, ref_offset, kind);
        self.relocs.dynamic_reloc(self.offset(), id, patch);
    }

    fn new_dynamic_label(&mut self) -> DynamicLabel {
        self.relocs.new_dynamic_label()
    }

    fn dynamic_label(&mut self, id: DynamicLabel) {
        self.relocs.dynamic_label(id, self.offset());
    }

    fn version(&self) -> SBPFVersion {
        self.version
    }

    fn opcode(&self) -> TemplateOpcode {
        self.opcode
            .expect("not generating the template for an instruction")
    }

    fn bpf_taken_branch(&mut self, next_insn_in_temp: bool) {
        arch::jit_taken_branch(self, next_insn_in_temp);
    }

    fn meter_checked(&mut self) {
        self.template.layout.checks_meter = true;
    }
}

// TODO: when dynasm supports const codegen, we can make these be generated at compile time into an
// array.
static JIT_TEMPLATES: [LazyLock<JitTemplates<MAX_JIT_TEMPLATE_SIZE>>; 6] = [
    LazyLock::new(|| generate_jit_templates(SBPFVersion::V0)),
    LazyLock::new(|| generate_jit_templates(SBPFVersion::V1)),
    LazyLock::new(|| generate_jit_templates(SBPFVersion::V2)),
    LazyLock::new(|| generate_jit_templates(SBPFVersion::V3)),
    LazyLock::new(|| generate_jit_templates(SBPFVersion::V4)),
    LazyLock::new(|| generate_jit_templates(SBPFVersion::Reserved)),
];

/// JIT templates for the SBPF `version`.
pub fn jit_templates(version: SBPFVersion) -> &'static JitTemplates<MAX_JIT_TEMPLATE_SIZE> {
    match version {
        SBPFVersion::V0 => &JIT_TEMPLATES[0],
        SBPFVersion::V1 => &JIT_TEMPLATES[1],
        SBPFVersion::V2 => &JIT_TEMPLATES[2],
        SBPFVersion::V3 => &JIT_TEMPLATES[3],
        SBPFVersion::V4 => &JIT_TEMPLATES[4],
        SBPFVersion::Reserved => &JIT_TEMPLATES[5],
    }
}

fn generate_jit_templates(version: SBPFVersion) -> JitTemplates<MAX_JIT_TEMPLATE_SIZE> {
    let mut templates = JitTemplates::empty();
    for opcode in TemplateOpcode::all() {
        let mut generator = JITGenerator::for_insn(version, &mut templates, opcode);
        arch::bpf_insn(&mut generator);
        generator.finalize();
    }
    for template in AuxTemplate::ALL {
        let mut generator = JITGenerator::new(version, templates.aux_builder(template), None);
        arch::aux_template(&mut generator, template);
        generator.finalize();
    }
    let mut generator = JITGenerator::new(version, templates.island_builder(), None);
    let island_entries = arch::island(&mut generator);
    generator.finalize();
    templates.island_entries = island_entries;
    templates
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        aligned_memory::AlignedMemory,
        codegen::generate::{interpreter, InterpreterGenerator},
        ebpf,
        elf::Executable,
        error::ProgramResult,
        memory_region::{MemoryMapping, MemoryRegion},
        program::{BuiltinProgram, FunctionRegistry},
        verifier::RequisiteVerifier,
        vm::{CallFrame, Config, ContextObject, EbpfVm, ExecutionMode},
    };
    use std::sync::Arc;

    /// Generating the templates panics if any of them needs more than `MAX_RELOCATIONS`, but we
    /// want this number to also be the lowest possible as well.
    #[test]
    fn templates_fit_max_relocations() {
        for &version in SBPFVersion::ALL {
            let templates = jit_templates(version);
            assert!(templates
                .layouts
                .iter()
                .any(|layout| usize::from(layout.num_relocations) == arch::MAX_RELOCATIONS));
        }
    }

    #[test]
    fn reserved_version_templates_and_interpreter() {
        let templates = jit_templates(SBPFVersion::Reserved);
        assert!(templates
            .layouts
            .iter()
            .any(|layout| usize::from(layout.num_relocations) == arch::MAX_RELOCATIONS));

        let interp = interpreter(SBPFVersion::Reserved);
        assert_eq!(interp.steps.len(), InterpreterGenerator::STEP_TABLE_SIZE);
    }

    #[test]
    fn reserved_version_execution_parity() {
        struct LocalContext {
            remaining: u64,
            mapping: Box<MemoryMapping>,
        }

        impl ContextObject for LocalContext {
            fn consume(&mut self, amount: u64) {
                self.remaining = self.remaining.saturating_sub(amount);
            }

            fn get_remaining(&self) -> u64 {
                self.remaining
            }

            fn active_mapping(&mut self) -> &mut MemoryMapping {
                &mut self.mapping
            }
        }

        // mov64 r0, 99; exit
        let prog = [
            0xb7, 0x00, 0x00, 0x00, 0x63, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let config = Config {
            enabled_sbpf_versions: SBPFVersion::V0..=SBPFVersion::Reserved,
            ..Config::default()
        };
        let loader = Arc::new(BuiltinProgram::new_loader(config.clone()));
        let executable = Executable::<LocalContext>::from_text_bytes(
            &prog,
            loader.clone(),
            SBPFVersion::Reserved,
            FunctionRegistry::default(),
        )
        .unwrap();
        executable.verify::<RequisiteVerifier>().unwrap();

        let run = |mode: &mut ExecutionMode| {
            let mut stack = AlignedMemory::<{ ebpf::HOST_ALIGN }>::zero_filled(config.stack_size());
            let mut heap = AlignedMemory::<{ ebpf::HOST_ALIGN }>::with_capacity(0);
            let stack_len = stack.len();
            let [rodata_region, bytecode_region] = executable.get_ro_regions();
            let mut regions = vec![
                rodata_region,
                bytecode_region,
                MemoryRegion::new(&raw mut *stack.as_slice_mut(), ebpf::MM_STACK_START),
                MemoryRegion::new(&raw mut *heap.as_slice_mut(), ebpf::MM_HEAP_START),
            ];
            let slot_bits = config.aligned_region_size.trailing_zeros();
            let mut used = vec![false; SBPFVersion::Reserved.aligned_memory_regions()];
            for region in &regions {
                let slot = region.vm_addr_range().start.wrapping_shr(slot_bits);
                if let Some(flag) = used.get_mut(slot as usize) {
                    *flag = true;
                }
            }
            for (slot, _) in used.iter().enumerate().filter(|(_, used)| !**used) {
                regions.push(MemoryRegion::new_empty(
                    (slot as u64).wrapping_shl(slot_bits),
                ));
            }
            let mapping = unsafe {
                MemoryMapping::from_regions(regions, &config, SBPFVersion::Reserved).unwrap()
            };
            let mut context = LocalContext {
                remaining: 1000,
                mapping,
            };
            let mut vm = EbpfVm::new(
                loader.clone(),
                SBPFVersion::Reserved,
                &mut context,
                stack_len,
            );
            let mut call_frames = vec![CallFrame::default(); config.max_call_depth];
            let (instruction_count, result) =
                vm.execute_program(&executable, mode, &mut call_frames);
            (instruction_count, result, vm.registers[11])
        };

        let expected = run(&mut ExecutionMode::Interpreted);
        assert_eq!(expected.0, 2);
        assert!(matches!(expected.1, ProgramResult::Ok(99)));
        assert_eq!(expected.2, 1);

        #[cfg(not(target_os = "windows"))]
        {
            executable.jit_compile().unwrap();
            let classic = run(&mut ExecutionMode::Jit);
            assert_eq!(classic.0, expected.0);
            assert!(matches!(classic.1, ProgramResult::Ok(99)));
            assert_eq!(classic.2, expected.2);
        }

        executable.parrot_compile().unwrap();
        if crate::codegen::host_supported() {
            let parrot_jit = run(&mut ExecutionMode::Jit);
            assert_eq!(parrot_jit.0, expected.0);
            assert!(matches!(parrot_jit.1, ProgramResult::Ok(99)));
            assert_eq!(parrot_jit.2, expected.2);

            let parrot_interp = run(&mut ExecutionMode::ParrotInterpreted);
            assert_eq!(parrot_interp.0, expected.0);
            assert!(matches!(parrot_interp.1, ProgramResult::Ok(99)));
            assert_eq!(parrot_interp.2, expected.2);
        }
    }
}
