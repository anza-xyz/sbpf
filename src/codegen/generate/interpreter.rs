//! Generation of the interpreter.

use super::{Generator, LabelRelocs, PatchFields, TemplateOpcode};
use crate::codegen::arch::{self, TemplateRelocationKind};
use crate::memory_management::{Mapping, ReadExecute};
use crate::program::SBPFVersion;
use dynasmrt::relocations::{Relocation, RelocationKind};
use dynasmrt::DynamicLabel;
#[cfg(feature = "runtime-dev")]
use std::convert::TryInto;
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
    pub(in crate::codegen) steps: Mapping<ReadExecute>,
    /// The length of the code of each step, which is followed by padding to the size of the step.
    #[cfg(feature = "runtime-dev")]
    pub(in crate::codegen) step_lens: Box<[u8]>,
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
    offset: usize,
    version: SBPFVersion,
    opcode: TemplateOpcode,
}

impl InterpreterGenerator {
    pub(in crate::codegen) const STEP_SIZE_LOG2: u8 = arch::INTERPRETER_STEP_SIZE_LOG2;
    pub(in crate::codegen) const STEP_TABLE_SIZE: usize = 0x1_0000 * (1 << Self::STEP_SIZE_LOG2);

    /// Offset into the `buffer` for this opcode.
    fn step_offset(opcode: TemplateOpcode) -> usize {
        opcode.index() << Self::STEP_SIZE_LOG2
    }

    #[cfg_attr(not(target_arch = "x86_64"), expect(dead_code))]
    pub(in crate::codegen) fn base(&self) -> *const u8 {
        self.buffer.as_ptr()
    }

    fn new(version: SBPFVersion, buffer: Mapping) -> Self {
        assert_eq!(buffer.len(), Self::STEP_TABLE_SIZE);
        Self {
            version,
            buffer,
            relocs: LabelRelocs::new(),
            island: None,
            offset: 0,
            opcode: TemplateOpcode(0),
        }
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
            .expect("island out of reach of the interpreter");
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
    #[cfg(feature = "runtime-dev")]
    let mut debug_image =
        super::super::debug::DebugImage::new(&format!("interpreter-{version:?}").to_lowercase());
    let buffer = cfg_select! {
        feature = "runtime-dev" => debug_image.map_interpreter(InterpreterGenerator::STEP_TABLE_SIZE),
        _ => arch::map_interpreter(InterpreterGenerator::STEP_TABLE_SIZE),
    };
    let mut generator = InterpreterGenerator::new(version, buffer);
    // The space after the code of a step traps if it is ever executed.
    generator.buffer.fill(arch::TRAP_FILL);
    #[cfg(feature = "runtime-dev")]
    let mut step_lens = vec![0; TemplateOpcode::COUNT];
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
        #[cfg(feature = "runtime-dev")]
        {
            step_lens[opcode.index()] = step_len.try_into().unwrap();
        }
    }

    let interpreter = Interpreter {
        steps: generator.buffer.protect(),
        #[cfg(feature = "runtime-dev")]
        step_lens: step_lens.into_boxed_slice(),
    };
    #[cfg(feature = "runtime-dev")]
    super::super::debug::finish_interpreter(debug_image, version, &interpreter);
    interpreter
}
