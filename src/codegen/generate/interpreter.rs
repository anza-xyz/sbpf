//! Generation of the interpreter.

use super::{Generator, LabelRelocs, PatchFields, TemplateOpcode};
use crate::codegen::arch::{self, SupportEntry, SupportingCode, TemplateRelocationKind};
use crate::memory_management::{Mapping, ReadExecute, HUGE_PAGE_SIZE};
use crate::program::SBPFVersion;
use dynasmrt::relocations::{Relocation, RelocationKind};
use dynasmrt::DynamicLabel;
use std::sync::LazyLock;

/// The interpreter step for the instructions with `opcode`, of the interpreter for the SBPF
/// `version`.
pub(in crate::codegen) fn interpreter_step(
    version: SBPFVersion,
    opcode: TemplateOpcode,
) -> *const u8 {
    &interpreter(version).steps[InterpreterGenerator::step_offset(opcode)]
}

pub(in crate::codegen) struct Interpreter {
    /// The steps, followed by the copy of the supporting code they call.
    pub(in crate::codegen) steps: Mapping<ReadExecute>,
}

impl Interpreter {
    /// The copy of the supporting code.
    pub(in crate::codegen) fn supports(&self) -> *const u8 {
        self.steps[InterpreterGenerator::SUPPORTS..].as_ptr()
    }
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
    /// The offsets of the entries of the supporting code.
    supports: arch::SupportEntries,
    offset: usize,
    version: SBPFVersion,
    opcode: TemplateOpcode,
}

impl InterpreterGenerator {
    pub(in crate::codegen) const STEP_SIZE_LOG2: u8 = arch::INTERPRETER_STEP_SIZE_LOG2;
    pub(in crate::codegen) const STEP_TABLE_SIZE: usize = 0x1_0000 * (1 << Self::STEP_SIZE_LOG2);
    /// The offset of the supporting code, right after the steps.
    const SUPPORTS: usize = Self::STEP_TABLE_SIZE;

    /// Offset into the `buffer` for this opcode.
    fn step_offset(opcode: TemplateOpcode) -> usize {
        opcode.index() << Self::STEP_SIZE_LOG2
    }

    #[cfg_attr(not(target_arch = "x86_64"), expect(dead_code))]
    pub(in crate::codegen) fn base(&self) -> *const u8 {
        self.buffer.as_ptr()
    }

    fn new(version: SBPFVersion, mut buffer: Mapping) -> Self {
        let supports = SupportingCode::get();
        let supports_end = Self::SUPPORTS.checked_add(supports.code.len()).unwrap();
        assert!(buffer.len() >= supports_end);
        const { assert!(Self::SUPPORTS.is_multiple_of(arch::SUPPORTS_ALIGNMENT)) };
        buffer[Self::SUPPORTS..supports_end].copy_from_slice(&supports.code);
        Self {
            version,
            buffer,
            relocs: LabelRelocs::new(),
            island: None,
            supports: supports.at(Self::SUPPORTS),
            offset: 0,
            opcode: TemplateOpcode(0),
        }
    }
}

impl InterpreterGenerator {
    /// Resolve a relative relocation reported at the current offset to the `target` offset.
    fn relative_reloc(
        &mut self,
        target: usize,
        target_offset: isize,
        field_offset: u8,
        ref_offset: u8,
        kind: u8,
    ) {
        let patch =
            PatchFields::<arch::Relocation>::new(target_offset, field_offset, ref_offset, kind)
                .at(self.offset);
        assert!(
            matches!(patch.relocation.kind(), RelocationKind::Relative),
            "unsupported relocation"
        );
        let base = self.buffer.as_ptr() as usize;
        let field = &mut self.buffer[patch.range(0)];
        patch
            .patch(field, base, target)
            .expect("relocation target out of reach of the interpreter");
    }
}

impl Generator for InterpreterGenerator {
    fn extend(&mut self, buffer: &[u8]) {
        let step_capacity = 1usize << Self::STEP_SIZE_LOG2;
        let remaining_capacity = step_capacity
            .checked_sub(self.offset % step_capacity)
            .unwrap();
        assert!(buffer.len() <= remaining_capacity, "step is too long!");
        let end = self.offset.checked_add(buffer.len()).unwrap();
        self.buffer[self.offset..end].copy_from_slice(buffer);
        self.offset = end;
    }

    fn offset(&self) -> usize {
        self.offset
    }

    fn global_reloc(
        &mut self,
        name: &'static str,
        target_offset: isize,
        field_offset: u8,
        ref_offset: u8,
        kind: u8,
    ) {
        let entry = arch::IslandEntry::of_global(name)
            .unwrap_or_else(|| panic!("global reference to an unknown symbol {}", name));
        let island = self
            .island
            .expect("the island precedes the code that refers to it");
        let target = island[entry as usize];
        self.relative_reloc(target, target_offset, field_offset, ref_offset, kind);
    }

    fn support_reloc(
        &mut self,
        support: SupportEntry,
        target_offset: isize,
        field_offset: u8,
        ref_offset: u8,
        encoding: u8,
    ) {
        let target = self.supports[support as usize];
        self.relative_reloc(target, target_offset, field_offset, ref_offset, encoding);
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
    let len = InterpreterGenerator::SUPPORTS
        .checked_add(SupportingCode::get().code.len())
        .unwrap();
    // Whole huge pages, so that the supporting code after the steps is in one too.
    let len = len.next_multiple_of(HUGE_PAGE_SIZE);
    let mut buffer = arch::map_interpreter(len);
    // The space after the code of a step traps if it is ever executed.
    buffer.fill(arch::TRAP_FILL);
    let mut generator = InterpreterGenerator::new(version, buffer);
    for opcode in TemplateOpcode::all() {
        let step_start = InterpreterGenerator::step_offset(opcode);
        generator.opcode = opcode;
        generator.offset = step_start;
        if opcode.op() == 0 {
            let start = generator.offset;
            generator.island =
                Some(arch::island(&mut generator).map(|entry| start.wrapping_add(entry)));
        }
        arch::bpf_insn(&mut generator);
        arch::interpreter_dispatch(&mut generator);
        let step_len = generator.offset.checked_sub(step_start).unwrap();
        assert!(
            step_len <= 1 << InterpreterGenerator::STEP_SIZE_LOG2,
            "step for {:#x} is too long",
            opcode.0
        );
        let step = &mut generator.buffer[step_start..generator.offset];
        generator.relocs.resolve(step, step_start);
    }

    let interpreter = Interpreter {
        steps: generator.buffer.protect(),
    };
    // The steps of a program are spread over the whole table, too many 4 KiB pages for the TLB.
    interpreter.steps.collapse_huge_pages();
    interpreter
}
