//! Generation of the interpreter.

use super::{patch_relative, Generator, LabelRelocs, PatchFields, TemplateOpcode};
use crate::codegen::arch::{self, SupportingCode, TemplateRelocationKind};
use crate::memory_management::{Mapping, ReadExecute};
use crate::program::SBPFVersion;
use dynasmrt::DynamicLabel;
use std::sync::LazyLock;

/// The interpreter step for the instructions with `opcode`, of the interpreter for the SBPF
/// `version`.
pub(in crate::codegen) fn interpreter_step(
    version: SBPFVersion,
    opcode: TemplateOpcode,
) -> *const u8 {
    &interpreter(version).code[InterpreterGenerator::step_offset(opcode)]
}

pub(in crate::codegen) struct Interpreter {
    /// The steps, followed by the supporting code they call.
    pub(in crate::codegen) code: Mapping<ReadExecute>,
    pub(in crate::codegen) supports: SupportingCode,
}

/// Generates the interpreter.
///
/// This interpreter uses a dispatch table with one step of `1 << STEP_SIZE_LOG2` bytes per
/// `TemplateOpcode`, each running its instruction and then dispatching the execution to the next
/// one directly.
pub(in crate::codegen) struct InterpreterGenerator {
    buffer: Mapping,
    relocs: LabelRelocs<arch::Relocation>,
    /// Location of the latest island entries.
    island: Option<arch::IslandEntries>,
    supports: Option<SupportingCode>,
    offset: usize,
    limit: usize,
    version: SBPFVersion,
    opcode: TemplateOpcode,
}

impl InterpreterGenerator {
    pub(in crate::codegen) const STEP_SIZE_LOG2: u8 = arch::INTERPRETER_STEP_SIZE_LOG2;
    pub(in crate::codegen) const STEP_TABLE_SIZE: usize = 0x1_0000 * (1 << Self::STEP_SIZE_LOG2);
    const SUPPORTS: usize = Self::STEP_TABLE_SIZE;
    const SUPPORTS_CAPACITY: usize = 16 * 1024;

    /// Offset into the `buffer` for this opcode.
    fn step_offset(opcode: TemplateOpcode) -> usize {
        opcode.index() << Self::STEP_SIZE_LOG2
    }

    #[cfg_attr(not(target_arch = "x86_64"), expect(dead_code))]
    pub(in crate::codegen) fn base(&self) -> *const u8 {
        self.buffer.as_ptr()
    }

    fn new(version: SBPFVersion) -> Self {
        let mut buffer = arch::map_interpreter(Self::SUPPORTS + Self::SUPPORTS_CAPACITY);
        buffer.fill(arch::TRAP_FILL);
        Self {
            version,
            buffer,
            relocs: LabelRelocs::new(),
            island: None,
            supports: None,
            offset: 0,
            limit: 0,
            opcode: TemplateOpcode(0),
        }
    }

    fn generate_at<T>(
        &mut self,
        start: usize,
        capacity: usize,
        generate: impl FnOnce(&mut Self) -> T,
    ) -> T {
        self.offset = start;
        self.limit = start.checked_add(capacity).unwrap();
        let result = generate(self);
        self.relocs
            .resolve(&mut self.buffer[start..self.offset], start);
        result
    }
}

impl Generator for InterpreterGenerator {
    fn extend(&mut self, buffer: &[u8]) {
        let end = self.offset.checked_add(buffer.len()).unwrap();
        assert!(end <= self.limit, "step or supporting code is too long!");
        self.buffer[self.offset..end].copy_from_slice(buffer);
        self.offset = end;
    }

    fn offset(&self) -> usize {
        self.offset
    }

    fn global_label(&mut self, name: &'static str) {
        self.relocs.global_label(name, self.offset);
    }

    fn global_reloc(
        &mut self,
        name: &'static str,
        target_offset: isize,
        field_offset: u8,
        ref_offset: u8,
        kind: u8,
    ) {
        let target = if name == "supports" {
            // The offsets of the supports are from the start of the `buffer`.
            0
        } else if let Some(target) = self.relocs.global(name) {
            target
        } else {
            let entry = arch::IslandEntry::of_global(name)
                .unwrap_or_else(|| panic!("global reference to an unknown symbol {}", name));
            let island = self
                .island
                .expect("the island precedes the code that refers to it");
            island[entry as usize]
        };
        let patch = PatchFields::new(target_offset, field_offset, ref_offset, kind).at(self.offset);
        patch_relative(&mut self.buffer, patch, target);
    }

    fn template_reloc(&mut self, _: TemplateRelocationKind, _: isize, _: u8, _: u8, _: u8) {
        // Intentionally empty: interpreter does not generate templates.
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
        self.relocs.dynamic_reloc(self.offset, id, patch);
    }

    fn new_dynamic_label(&mut self) -> DynamicLabel {
        self.relocs.new_dynamic_label()
    }

    fn dynamic_label(&mut self, id: DynamicLabel) {
        self.relocs.dynamic_label(id, self.offset);
    }

    fn version(&self) -> SBPFVersion {
        self.version
    }

    fn opcode(&self) -> TemplateOpcode {
        self.opcode
    }

    fn supports(&self) -> &SupportingCode {
        self.supports
            .as_ref()
            .expect("the supporting code is generated ahead of the steps")
    }

    fn bpf_taken_branch(&mut self, next_insn_in_temp: bool) {
        arch::interpreter_taken_branch(self, next_insn_in_temp);
    }

    fn meter_checked(&mut self) {
        // Intentionally empty: every step checks the meter.
    }
}

static INTERPRETERS: [LazyLock<Interpreter>; 5] = [
    LazyLock::new(|| generate_interpreter(SBPFVersion::V0)),
    LazyLock::new(|| generate_interpreter(SBPFVersion::V1)),
    LazyLock::new(|| generate_interpreter(SBPFVersion::V2)),
    LazyLock::new(|| generate_interpreter(SBPFVersion::V3)),
    LazyLock::new(|| generate_interpreter(SBPFVersion::V4)),
];

/// The interpreter for the SBPF `version`.
pub(in crate::codegen) fn interpreter(version: SBPFVersion) -> &'static Interpreter {
    &INTERPRETERS[version as usize]
}

fn generate_interpreter(version: SBPFVersion) -> Interpreter {
    let mut generator = InterpreterGenerator::new(version);
    let supports = generator.generate_at(
        InterpreterGenerator::SUPPORTS,
        InterpreterGenerator::SUPPORTS_CAPACITY,
        SupportingCode::generate,
    );
    generator.supports = Some(supports);
    for opcode in TemplateOpcode::all() {
        let step_start = InterpreterGenerator::step_offset(opcode);
        generator.opcode = opcode;
        let capacity = 1 << InterpreterGenerator::STEP_SIZE_LOG2;
        generator.generate_at(step_start, capacity, |generator| {
            if opcode.op() == 0 {
                generator.island =
                    Some(arch::island(generator).map(|entry| step_start.wrapping_add(entry)));
            }
            arch::bpf_insn(generator);
            arch::interpreter_dispatch(generator);
        });
    }

    Interpreter {
        code: generator.buffer.protect(),
        supports: generator.supports.unwrap(),
    }
}
