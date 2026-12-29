#![allow(clippy::literal_string_with_formatting_args)]

use byteorder::{ByteOrder, LittleEndian};
use solana_sbpf::{
    aligned_memory::AlignedMemory,
    assert_error, ebpf,
    elf::{load_and_verify, ElfError, Executable, VerifiedElf},
    elf_parser::{
        consts::{
            ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, ELFOSABI_NONE, EM_BPF, ET_REL,
            SHT_PROGBITS,
        },
        types::{Elf64Ehdr, Elf64Phdr, Elf64Shdr, Elf64Sym},
        Elf64, ElfParserError, DEBUG_SYMBOL_NAME_LENGTH_MAXIMUM, SECTION_NAME_LENGTH_MAXIMUM,
    },
    error::EbpfError,
    memory_region::{AccessType, MemoryMapping, MemoryRegion},
    program::{BuiltinFunctionDefinition, BuiltinProgram, FunctionRegistry, SBPFVersion},
    test_syscalls,
    test_utils::TestContextObject,
    verifier::RequisiteVerifier,
    vm::Config,
};
use std::{fs::File, io::Read, sync::Arc};

type ElfExecutable = Executable<TestContextObject>;

fn loader() -> Arc<BuiltinProgram<TestContextObject>> {
    let mut loader = BuiltinProgram::new_loader(Config::default());
    test_syscalls::SyscallString::register(&mut loader, "log").unwrap();
    test_syscalls::SyscallU64::register(&mut loader, "log_64").unwrap();
    Arc::new(loader)
}

#[test]
fn test_strict_header() {
    let elf_bytes = std::fs::read("tests/elfs/strict_header.so").expect("failed to read elf file");
    let loader = loader();

    // Check that the unmodified file can be parsed
    {
        let loader = Arc::new(BuiltinProgram::new_loader(Config {
            enable_symbol_and_section_labels: true,
            ..Config::default()
        }));
        let executable = ElfExecutable::load(&elf_bytes, loader.clone()).unwrap();
        let (name, _pc) = executable.get_function_registry().lookup_by_key(4).unwrap();
        assert_eq!(name, b"entrypoint");
    }

    // Check that using a reserved SBPF version fails
    {
        let mut elf_bytes = elf_bytes.clone();
        elf_bytes[0x0030] = 0xFF;
        let err = ElfExecutable::load(&elf_bytes, loader.clone()).unwrap_err();
        assert_eq!(err, ElfError::UnsupportedSBPFVersion);
    }

    // Check that an empty file fails
    let err = ElfExecutable::load_with_strict_parser(&[], loader.clone()).unwrap_err();
    assert_eq!(err, ElfParserError::OutOfBounds);

    // Break the file header one byte at a time
    let expected_results = std::iter::repeat_n(&Err(ElfParserError::InvalidFileHeader), 16)
        .chain(std::iter::repeat_n(&Ok(()), 2))
        .chain(std::iter::repeat_n(
            &Err(ElfParserError::InvalidFileHeader),
            22,
        ))
        .chain(std::iter::repeat_n(&Ok(()), 12))
        .chain(std::iter::repeat_n(
            &Err(ElfParserError::InvalidFileHeader),
            6,
        ))
        .chain(std::iter::repeat_n(&Ok(()), 6));
    for (offset, expected) in (0..std::mem::size_of::<Elf64Ehdr>()).zip(expected_results) {
        let mut elf_bytes = elf_bytes.clone();
        elf_bytes[offset] = 0xAF;
        let result = ElfExecutable::load_with_strict_parser(&elf_bytes, loader.clone()).map(|_| ());
        assert_eq!(&result, expected);
    }

    // Break the program header table one byte at a time
    let expected_results_readonly =
        std::iter::repeat_n(&Err(ElfParserError::InvalidProgramHeader), 48)
            .chain(std::iter::repeat_n(&Ok(()), 8))
            .collect::<Vec<_>>();
    let expected_results = vec![
        expected_results_readonly.iter(),
        expected_results_readonly.iter(),
    ];
    for (header_index, expected_results) in expected_results.into_iter().enumerate() {
        for (offset, expected) in (std::mem::size_of::<Elf64Ehdr>()
            + std::mem::size_of::<Elf64Phdr>() * header_index
            ..std::mem::size_of::<Elf64Ehdr>()
                + std::mem::size_of::<Elf64Phdr>() * (header_index + 1))
            .zip(expected_results)
        {
            let mut elf_bytes = elf_bytes.clone();
            elf_bytes[offset] = 0xAF;
            let result =
                ElfExecutable::load_with_strict_parser(&elf_bytes, loader.clone()).map(|_| ());
            assert_eq!(&&result, expected);
        }
    }

    // Check that skipping the rodata without the PF_X flag indication fails
    {
        let program_header = &elf_bytes[std::mem::size_of::<Elf64Ehdr>()
            + std::mem::size_of::<Elf64Phdr>()
            ..std::mem::size_of::<Elf64Ehdr>() + std::mem::size_of::<Elf64Phdr>() * 2];
        let mut elf_bytes = elf_bytes.clone();
        elf_bytes[std::mem::offset_of!(Elf64Ehdr, e_phnum)] = 1;
        elf_bytes[std::mem::size_of::<Elf64Ehdr>() + std::mem::offset_of!(Elf64Phdr, p_offset)] =
            0x40;
        let err = ElfExecutable::load_with_strict_parser(&elf_bytes, loader.clone()).unwrap_err();
        assert_eq!(err, ElfParserError::InvalidFileHeader);
        // Check that skipping the rodata with the PF_X flag indication succeeds
        elf_bytes[std::mem::size_of::<Elf64Ehdr>()
            ..std::mem::size_of::<Elf64Ehdr>() + std::mem::size_of::<Elf64Phdr>()]
            .copy_from_slice(program_header);
        elf_bytes[std::mem::size_of::<Elf64Ehdr>() + std::mem::offset_of!(Elf64Phdr, p_offset)] =
            0x78;
        ElfExecutable::load_with_strict_parser(&elf_bytes, loader.clone()).unwrap();
    }

    // Check that an unaligned program header length fails
    {
        let mut elf_bytes = elf_bytes.clone();
        elf_bytes[0x98] = 0x29;
        elf_bytes[0xA0] = 0x29;
        let err = ElfExecutable::load_with_strict_parser(&elf_bytes, loader.clone()).unwrap_err();
        assert_eq!(err, ElfParserError::InvalidProgramHeader);
    }
}

#[test]
fn test_validate() {
    let elf_bytes = std::fs::read("tests/elfs/relative_call_sbpfv0.so").unwrap();
    let elf = Elf64::parse(&elf_bytes).unwrap();
    let mut header = elf.file_header().clone();

    let write_header = |header: Elf64Ehdr| unsafe {
        let mut bytes = elf_bytes.clone();
        std::ptr::write(bytes.as_mut_ptr().cast::<Elf64Ehdr>(), header);
        bytes
    };

    ElfExecutable::validate(&elf, &elf_bytes).expect("validation failed");

    header.e_ident.ei_class = ELFCLASS32;
    let bytes = write_header(header.clone());
    // the new parser rejects anything other than ELFCLASS64 directly
    Elf64::parse(&bytes).expect_err("allowed bad class");

    header.e_ident.ei_class = ELFCLASS64;
    let bytes = write_header(header.clone());
    ElfExecutable::validate(&Elf64::parse(&bytes).unwrap(), &elf_bytes).expect("validation failed");

    header.e_ident.ei_data = ELFDATA2MSB;
    let bytes = write_header(header.clone());
    // the new parser only supports little endian
    Elf64::parse(&bytes).expect_err("allowed big endian");

    header.e_ident.ei_data = ELFDATA2LSB;
    let bytes = write_header(header.clone());
    ElfExecutable::validate(&Elf64::parse(&bytes).unwrap(), &elf_bytes).expect("validation failed");

    header.e_ident.ei_osabi = 1;
    let bytes = write_header(header.clone());
    ElfExecutable::validate(&Elf64::parse(&bytes).unwrap(), &elf_bytes)
        .expect_err("allowed wrong abi");

    header.e_ident.ei_osabi = ELFOSABI_NONE;
    let bytes = write_header(header.clone());
    ElfExecutable::validate(&Elf64::parse(&bytes).unwrap(), &elf_bytes).expect("validation failed");

    header.e_machine = 42;
    let bytes = write_header(header.clone());
    ElfExecutable::validate(&Elf64::parse(&bytes).unwrap(), &elf_bytes)
        .expect_err("allowed wrong machine");

    header.e_machine = EM_BPF;
    let bytes = write_header(header.clone());
    ElfExecutable::validate(&Elf64::parse(&bytes).unwrap(), &elf_bytes).expect("validation failed");

    header.e_type = ET_REL;
    let bytes = write_header(header);
    ElfExecutable::validate(&Elf64::parse(&bytes).unwrap(), &elf_bytes)
        .expect_err("allowed wrong type");
}

#[test]
fn test_load() {
    let mut file = File::open("tests/elfs/relative_call_sbpfv0.so").expect("file open failed");
    let mut elf_bytes = Vec::new();
    file.read_to_end(&mut elf_bytes)
        .expect("failed to read elf file");
    ElfExecutable::load(&elf_bytes, loader()).expect("validation failed");
}

#[test]
fn test_load_unaligned() {
    let mut elf_bytes =
        std::fs::read("tests/elfs/relative_call_sbpfv0.so").expect("failed to read elf file");
    // The default allocator allocates aligned memory. Move the ELF slice to
    // elf_bytes.as_ptr() + 1 to make it unaligned and test unaligned
    // parsing.
    elf_bytes.insert(0, 0);
    ElfExecutable::load(&elf_bytes[1..], loader()).expect("validation failed");
}

#[test]
fn test_entrypoint() {
    let loader = loader();

    let mut file = File::open("tests/elfs/relative_call_sbpfv0.so").expect("file open failed");
    let mut elf_bytes = Vec::new();
    file.read_to_end(&mut elf_bytes)
        .expect("failed to read elf file");
    let elf = ElfExecutable::load(&elf_bytes, loader.clone()).expect("validation failed");
    let parsed_elf = Elf64::parse(&elf_bytes).unwrap();
    let executable: &Executable<TestContextObject> = &elf;
    assert_eq!(4, executable.get_entrypoint_instruction_offset());

    let write_header = |header: Elf64Ehdr| unsafe {
        let mut bytes = elf_bytes.clone();
        std::ptr::write(bytes.as_mut_ptr().cast::<Elf64Ehdr>(), header);
        bytes
    };

    let mut header = parsed_elf.file_header().clone();
    let initial_e_entry = header.e_entry;

    header.e_entry += 8;
    let elf_bytes = write_header(header.clone());
    let elf = ElfExecutable::load(&elf_bytes, loader.clone()).expect("validation failed");
    let executable: &Executable<TestContextObject> = &elf;
    assert_eq!(5, executable.get_entrypoint_instruction_offset());

    header.e_entry = 1;
    let elf_bytes = write_header(header.clone());
    assert!(matches!(
        ElfExecutable::load(&elf_bytes, loader.clone()),
        Err(ElfError::EntrypointOutOfBounds)
    ));

    header.e_entry = u64::MAX;
    let elf_bytes = write_header(header.clone());
    assert!(matches!(
        ElfExecutable::load(&elf_bytes, loader.clone()),
        Err(ElfError::EntrypointOutOfBounds)
    ));

    header.e_entry = initial_e_entry + ebpf::INSN_SIZE as u64 + 1;
    let elf_bytes = write_header(header.clone());
    assert!(matches!(
        ElfExecutable::load(&elf_bytes, loader.clone()),
        Err(ElfError::InvalidEntrypoint)
    ));

    header.e_entry = initial_e_entry;
    let elf_bytes = write_header(header);
    let elf = ElfExecutable::load(&elf_bytes, loader).expect("validation failed");
    let executable: &Executable<TestContextObject> = &elf;
    assert_eq!(4, executable.get_entrypoint_instruction_offset());
}

#[test]
fn test_from_text_bytes_entrypoint() {
    let program = [
        [0xb7, 0x00, 0, 0, 1, 0, 0, 0], // mov64 r0, 1
        [0x95, 0, 0, 0, 0, 0, 0, 0],    // exit
    ]
    .concat();

    for &sbpf_version in SBPFVersion::ALL {
        for (text, entry_pc, expected) in [
            (&program[..], None, Ok(0)),
            (&program[..], Some(0), Ok(0)),
            (&program[..], Some(1), Ok(1)),
            (&program[..], Some(2), Err(ElfError::EntrypointOutOfBounds)),
            (
                &program[..],
                Some(usize::MAX),
                Err(ElfError::EntrypointOutOfBounds),
            ),
            // The verifier rejects an empty program.
            (&[][..], None, Ok(0)),
            (&[][..], Some(1), Err(ElfError::EntrypointOutOfBounds)),
        ] {
            let mut function_registry = FunctionRegistry::default();
            if let Some(entry_pc) = entry_pc {
                function_registry
                    .register_function(
                        ebpf::hash_symbol_name(b"entrypoint"),
                        *b"entrypoint",
                        entry_pc,
                    )
                    .unwrap();
            }
            let result =
                ElfExecutable::new_from_text_bytes(text, loader(), sbpf_version, function_registry)
                    .map(|executable| executable.get_entrypoint_instruction_offset());

            assert_eq!(result, expected);
        }
    }
}

#[test]
fn test_text_section_at_region_boundary() {
    let mut elf_bytes =
        std::fs::read("tests/elfs/relative_call_sbpfv0.so").expect("failed to read elf file");

    let (shdr_offset, mut shdr, e_entry) = {
        let elf = Elf64::parse(&elf_bytes).unwrap();
        let header = elf.file_header();
        let (index, section) = elf
            .section_header_table()
            .iter()
            .enumerate()
            .find(|(_, section)| elf.section_name(section.sh_name).ok() == Some(&b".text"[..]))
            .unwrap();
        (
            header.e_shoff as usize + index * header.e_shentsize as usize,
            section.clone(),
            header.e_entry,
        )
    };

    let new_e_entry = ebpf::MM_REGION_SIZE + (e_entry - shdr.sh_addr);
    shdr.sh_addr = ebpf::MM_REGION_SIZE;
    unsafe {
        std::ptr::write_unaligned(
            elf_bytes.as_mut_ptr().add(shdr_offset).cast::<Elf64Shdr>(),
            shdr,
        );
        let mut header = Elf64::parse(&elf_bytes).unwrap().file_header().clone();
        header.e_entry = new_e_entry;
        std::ptr::write(elf_bytes.as_mut_ptr().cast::<Elf64Ehdr>(), header);
    }

    assert!(matches!(
        ElfExecutable::load(&elf_bytes, loader()),
        Err(ElfError::ValueOutOfBounds)
    ));
}

fn new_section(sh_addr: u64, sh_size: u64) -> Elf64Shdr {
    Elf64Shdr {
        sh_addr,
        sh_offset: sh_addr.checked_sub(ebpf::MM_REGION_SIZE).unwrap_or(sh_addr),
        sh_size,
        sh_name: 0,
        sh_type: 0,
        sh_flags: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 0,
        sh_entsize: 0,
    }
}

#[test]
fn test_owned_ro_sections_not_contiguous() {
    let config = Config::default();
    let elf_bytes: [u8; 512] = std::array::from_fn(|i| i as u8);

    // there's a non-rodata section between two rodata sections
    let s1 = new_section(10, 10);
    let s2 = new_section(20, 10);
    let s3 = new_section(30, 10);

    let sections: [(Option<&[u8]>, &Elf64Shdr); 3] = [
        (Some(b".text"), &s1),
        (Some(b".dynamic"), &s2),
        (Some(b".rodata"), &s3),
    ];
    assert_eq!(
        ElfExecutable::parse_ro_sections(&config, sections, &elf_bytes),
        Ok([
            &[0; 10][..],
            &elf_bytes[10..20],
            &[0; 10],
            &elf_bytes[30..40]
        ]
        .concat())
    );
}

#[test]
fn test_owned_ro_sections_with_sh_offset() {
    let config = Config {
        reject_broken_elfs: false,
        ..Config::default()
    };
    let elf_bytes: [u8; 512] = std::array::from_fn(|i| i as u8);

    let s1 = new_section(10, 10);
    let mut s2 = new_section(20, 10);
    s2.sh_offset = 30;

    let sections: [(Option<&[u8]>, &Elf64Shdr); 2] =
        [(Some(b".text"), &s1), (Some(b".rodata"), &s2)];
    assert_eq!(
        ElfExecutable::parse_ro_sections(&config, sections, &elf_bytes),
        Ok([&[0; 10][..], &elf_bytes[10..20], &elf_bytes[30..40]].concat())
    );
}

#[test]
fn test_sh_offset_not_same_as_vaddr() {
    let config = Config {
        reject_broken_elfs: true,
        enabled_sbpf_versions: SBPFVersion::V0..=SBPFVersion::V0,
        ..Config::default()
    };
    let elf_bytes = [0u8; 512];

    let mut s1 = new_section(10, 10);

    {
        let sections: [(Option<&[u8]>, &Elf64Shdr); 1] = [(Some(b".text"), &s1)];
        assert!(ElfExecutable::parse_ro_sections(&config, sections, &elf_bytes).is_ok());
    }

    s1.sh_offset = 0;
    let sections: [(Option<&[u8]>, &Elf64Shdr); 1] = [(Some(b".text"), &s1)];
    assert_eq!(
        ElfExecutable::parse_ro_sections(&config, sections, &elf_bytes),
        Err(ElfError::ValueOutOfBounds)
    );
}

#[test]
fn test_owned_ro_region_no_initial_gap() {
    let config = Config::default();
    let elf_bytes = [0u8; 512];

    // need an owned buffer so we can zero the address space taken by s2
    let s1 = new_section(0, 10);
    let s2 = new_section(10, 10);
    let s3 = new_section(20, 10);

    let sections: [(Option<&[u8]>, &Elf64Shdr); 3] = [
        (Some(b".text"), &s1),
        (Some(b".dynamic"), &s2),
        (Some(b".rodata"), &s3),
    ];
    let ro_section = ElfExecutable::parse_ro_sections(&config, sections, &elf_bytes).unwrap();
    let regions = vec![
        MemoryRegion::new_empty(0),
        MemoryRegion::new(&raw const ro_section[..], ebpf::MM_REGION_SIZE),
    ];
    let memory_mapping =
        unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V0) }.unwrap();

    // [0..s3.sh_addr + s3.sh_size] is the valid ro memory area
    assert_eq!(
        memory_mapping
            .map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE,
                (s3.sh_addr + s3.sh_size) as u32,
            )
            .unwrap()
            .ptr()
            .addr(),
        ro_section.as_ptr().addr(),
    );

    // one byte past the ro section is not mappable
    memory_mapping
        .map(
            AccessType::Load,
            ebpf::MM_REGION_SIZE + s3.sh_addr + s3.sh_size,
            1,
        )
        .unwrap_err();
}

#[test]
fn test_owned_ro_region_initial_gap_mappable() {
    let config = Config::default();
    let elf_bytes = [0u8; 512];

    // the first section starts at a non-zero offset
    let s1 = new_section(10, 10);
    let s2 = new_section(20, 10);
    let s3 = new_section(30, 10);

    let sections: [(Option<&[u8]>, &Elf64Shdr); 3] = [
        (Some(b".text"), &s1),
        (Some(b".dynamic"), &s2),
        (Some(b".rodata"), &s3),
    ];
    let ro_section = ElfExecutable::parse_ro_sections(&config, sections, &elf_bytes).unwrap();
    let regions = vec![
        MemoryRegion::new_empty(0),
        MemoryRegion::new(&raw const ro_section[..], ebpf::MM_REGION_SIZE),
    ];
    let memory_mapping =
        unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V0) }.unwrap();

    // [s1.sh_addr..s3.sh_addr + s3.sh_size] is where the readonly data is.
    // But for backwards compatibility [0..s1.sh_addr] is mappable too (and zeroed).
    assert_eq!(
        memory_mapping
            .map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE,
                (s3.sh_addr + s3.sh_size) as u32,
            )
            .unwrap()
            .ptr()
            .addr(),
        ro_section.as_ptr().addr(),
    );

    // one byte past the ro section is not mappable
    memory_mapping
        .map(
            AccessType::Load,
            ebpf::MM_REGION_SIZE + s3.sh_addr + s3.sh_size,
            1,
        )
        .unwrap_err();
}

#[test]
#[should_panic(expected = r#"validation failed: WritableSectionNotSupported(".data")"#)]
fn test_writable_data_section() {
    let elf_bytes =
        std::fs::read("tests/elfs/data_section_sbpfv0.so").expect("failed to read elf file");
    ElfExecutable::load(&elf_bytes, loader()).expect("validation failed");
}

#[test]
#[should_panic(expected = r#"validation failed: WritableSectionNotSupported(".bss")"#)]
fn test_bss_section() {
    let elf_bytes =
        std::fs::read("tests/elfs/bss_section_sbpfv0.so").expect("failed to read elf file");
    ElfExecutable::load(&elf_bytes, loader()).expect("validation failed");
}

#[test]
#[should_panic(expected = "validation failed: InvalidProgramHeader")]
fn test_program_headers_overflow() {
    let elf_bytes =
        std::fs::read("tests/elfs/program_headers_overflow.so").expect("failed to read elf file");
    ElfExecutable::load(&elf_bytes, loader()).expect("validation failed");
}

#[test]
#[should_panic(expected = "validation failed: RelativeJumpOutOfBounds(8)")]
fn test_relative_call_oob_backward() {
    let mut elf_bytes =
        std::fs::read("tests/elfs/relative_call_sbpfv0.so").expect("failed to read elf file");
    LittleEndian::write_i32(&mut elf_bytes[0x164..0x168], -11i32);
    ElfExecutable::load(&elf_bytes, loader()).expect("validation failed");
}

#[test]
#[should_panic(expected = "validation failed: RelativeJumpOutOfBounds(11)")]
fn test_relative_call_oob_forward() {
    let mut elf_bytes =
        std::fs::read("tests/elfs/relative_call_sbpfv0.so").expect("failed to read elf file");
    LittleEndian::write_i32(&mut elf_bytes[0x17c..0x180], 5);
    ElfExecutable::load(&elf_bytes, loader()).expect("validation failed");
}

#[test]
#[should_panic(expected = "validation failed: UnresolvedSymbol(\"log\", 39, 312)")]
fn test_err_unresolved_syscall_reloc_64_32() {
    let loader = BuiltinProgram::new_loader(Config {
        enabled_sbpf_versions: SBPFVersion::V0..=SBPFVersion::V0,
        reject_broken_elfs: true,
        ..Config::default()
    });
    let elf_bytes =
        std::fs::read("tests/elfs/syscall_reloc_64_32_sbpfv0.so").expect("failed to read elf file");
    ElfExecutable::load(&elf_bytes, Arc::new(loader)).expect("validation failed");
}

#[test]
fn test_long_section_name() {
    let elf_bytes = std::fs::read("tests/elfs/long_section_name.so").unwrap();
    assert_error!(
        Elf64::parse(&elf_bytes),
        "StringTooLong({:?}, {})",
        ".bss.__rust_no_alloc_shim_is_unstable"
            .get(0..SECTION_NAME_LENGTH_MAXIMUM)
            .unwrap(),
        SECTION_NAME_LENGTH_MAXIMUM
    );
}

fn loader_with_labels() -> Arc<BuiltinProgram<TestContextObject>> {
    let mut loader = BuiltinProgram::new_loader(Config {
        enable_symbol_and_section_labels: true,
        ..Config::default()
    });
    test_syscalls::SyscallString::register(&mut loader, "log").unwrap();
    test_syscalls::SyscallU64::register(&mut loader, "log_64").unwrap();
    Arc::new(loader)
}

/// Asserts that the label over `SYMBOL_NAME_LENGTH_MAXIMUM` is kept and the one
/// over `DEBUG_SYMBOL_NAME_LENGTH_MAXIMUM` is skipped.
fn assert_label_lengths(executable: &ElfExecutable) {
    let lengths: Vec<usize> = executable
        .get_function_registry()
        .iter()
        .map(|(_key, (name, _pc))| name.len())
        .collect();
    assert!(lengths.iter().any(|length| *length > 64));
    assert!(lengths
        .iter()
        .all(|length| *length <= DEBUG_SYMBOL_NAME_LENGTH_MAXIMUM));
}

#[test]
fn test_long_symbol_name_lenient() {
    let elf_bytes = std::fs::read("tests/elfs/long_symbol_name_sbpfv0.so").unwrap();
    let executable = ElfExecutable::load(&elf_bytes, loader_with_labels()).unwrap();
    assert!(executable
        .get_function_registry()
        .lookup_by_name(b"entrypoint")
        .is_some());
    assert_label_lengths(&executable);
}

#[test]
fn test_long_symbol_name_strict() {
    let elf_bytes = std::fs::read("tests/elfs/long_symbol_name.so").unwrap();
    let executable = ElfExecutable::load(&elf_bytes, loader_with_labels()).unwrap();
    assert!(executable
        .get_function_registry()
        .lookup_by_name(b"entrypoint")
        .is_some());
    assert_label_lengths(&executable);
}

#[test]
fn test_stripped_elf_labels() {
    // elfs.sh strips this one, which leaves an empty .strtab without a .symtab.
    let elf_bytes = std::fs::read("tests/elfs/relative_call.so").unwrap();
    ElfExecutable::load(&elf_bytes, loader_with_labels()).unwrap();
}

#[test]
fn test_long_dynamic_symbol_name() {
    // Relocation resolves symbols by name, so its limit is consensus relevant
    // and stays where it is.
    let elf_bytes = std::fs::read("tests/elfs/long_dynamic_symbol_name_sbpfv0.so").unwrap();
    assert_error!(ElfExecutable::load(&elf_bytes, loader()), "UnknownSymbol");
    assert_error!(
        ElfExecutable::load(&elf_bytes, loader_with_labels()),
        "UnknownSymbol"
    );
}

#[test]
fn test_parse_file_header_unaligned() {
    let header_len = std::mem::size_of::<Elf64Ehdr>();
    let header_align = std::mem::align_of::<u64>();

    let header_bytes = (0..header_len as u8).collect::<Vec<_>>();

    // Fail - Truncated header
    let err = Elf64::parse_file_header(&header_bytes[..header_len - 1]).unwrap_err();
    assert_eq!(err, ElfParserError::OutOfBounds);

    // Set up our initial, aligned buffer.
    let mut buffer = AlignedMemory::<{ ebpf::HOST_ALIGN }>::zero_filled(header_len + header_align);
    buffer.as_slice_mut()[..header_len].copy_from_slice(&header_bytes);
    let expected_header = Elf64::parse_file_header(buffer.as_slice())
        .unwrap()
        .1
        .clone();

    // Success
    for misalignment in 1..header_align {
        buffer.as_slice_mut()[misalignment..header_len + misalignment]
            .copy_from_slice(&header_bytes);
        let bytes = &buffer.as_slice()[misalignment..];
        let (_, header) = Elf64::parse_file_header(bytes).unwrap();
        assert_eq!(header, &expected_header);
        assert!(std::ptr::eq(header, bytes.as_ptr().cast()));
    }
}

#[test]
fn test_parse_program_header_unaligned() {
    let header_len = std::mem::size_of::<Elf64Phdr>();
    let table_len = 2 * header_len;
    let header_align = std::mem::align_of::<u64>();

    let table_bytes = (0..table_len as u8).collect::<Vec<_>>();

    // Fail - Truncated table
    let err = Elf64::slice_from_bytes::<Elf64Phdr>(&table_bytes[..table_len - 1], 0..table_len)
        .unwrap_err();
    assert_eq!(err, ElfParserError::OutOfBounds);

    // Set up our initial, aligned buffer.
    let mut buffer = AlignedMemory::<{ ebpf::HOST_ALIGN }>::zero_filled(table_len + header_align);
    buffer.as_slice_mut()[..table_len].copy_from_slice(&table_bytes);
    let expected_headers = Elf64::slice_from_bytes::<Elf64Phdr>(buffer.as_slice(), 0..table_len)
        .unwrap()
        .to_vec();
    assert_eq!(expected_headers.len(), 2);

    // Success
    for misalignment in 1..header_align {
        buffer.as_slice_mut()[misalignment..table_len + misalignment].copy_from_slice(&table_bytes);
        let bytes = &buffer.as_slice()[misalignment..];
        let headers = Elf64::slice_from_bytes::<Elf64Phdr>(bytes, 0..table_len).unwrap();
        assert_eq!(headers, expected_headers.as_slice());
        for (index, header) in headers.iter().enumerate() {
            assert!(std::ptr::eq(
                header,
                bytes[index * header_len..].as_ptr().cast()
            ));
        }
    }
}

#[test]
fn test_load_with_strict_parser_unaligned() {
    let elf_bytes = std::fs::read("tests/elfs/strict_header.so").expect("failed to read elf file");
    let headers_len = std::mem::size_of::<Elf64Ehdr>() + 2 * std::mem::size_of::<Elf64Phdr>();
    let header_align = std::mem::align_of::<u64>();

    let mut buffer =
        AlignedMemory::<{ ebpf::HOST_ALIGN }>::zero_filled(elf_bytes.len() + header_align);
    for loader in [loader(), loader_with_labels()] {
        // Break the headers one byte at a time, then leave them intact.
        for corrupted_offset in (0..headers_len).map(Some).chain([None]) {
            let mut elf_bytes = elf_bytes.clone();
            if let Some(offset) = corrupted_offset {
                elf_bytes[offset] ^= 0xFF;
            }
            let mut load_at = |offset: usize| {
                let range = offset..offset + elf_bytes.len();
                buffer.as_slice_mut()[range.clone()].copy_from_slice(&elf_bytes);
                ElfExecutable::load_with_strict_parser(&buffer.as_slice()[range], loader.clone())
            };

            let expected = load_at(0);
            for misalignment in 1..header_align {
                let result = load_at(misalignment);
                match (&expected, &result) {
                    (Ok(expected), Ok(result)) => {
                        assert_eq!(expected.get_text_bytes(), result.get_text_bytes());
                        assert_eq!(expected.get_ro_section(), result.get_ro_section());
                        assert_eq!(
                            expected.get_entrypoint_instruction_offset(),
                            result.get_entrypoint_instruction_offset()
                        );
                        assert_eq!(
                            expected.get_function_registry(),
                            result.get_function_registry()
                        );
                    }
                    _ => assert_eq!(expected.as_ref().err(), result.as_ref().err()),
                }
            }
        }
    }
}

#[test]
fn test_strict_parser_program_headers() {
    let elf_bytes = std::fs::read("tests/elfs/strict_header.so").unwrap();
    let e_phnum = std::mem::offset_of!(Elf64Ehdr, e_phnum);
    let p_offset = std::mem::offset_of!(Elf64Phdr, p_offset);
    let header_len = std::mem::size_of::<Elf64Phdr>();
    let first_header = std::mem::size_of::<Elf64Ehdr>();
    let second_header = first_header + header_len;
    let load = |elf_bytes: &[u8]| ElfExecutable::load_with_strict_parser(elf_bytes, loader());

    // Success - Rodata and bytecode
    let executable = load(&elf_bytes).unwrap();
    assert_eq!(executable.get_ro_section(), &elf_bytes[0xE8..0xF0]);
    assert_eq!(executable.get_text_bytes().1, &elf_bytes[0xF0..0x120]);

    // Success - Bytecode only
    {
        let mut elf_bytes = elf_bytes.clone();
        elf_bytes[e_phnum] = 1;
        elf_bytes.copy_within(second_header..second_header + header_len, first_header);
        LittleEndian::write_u64(&mut elf_bytes[first_header + p_offset..], 0x78);
        let executable = load(&elf_bytes).unwrap();
        assert!(executable.get_ro_section().is_empty());
        assert_eq!(executable.get_text_bytes().1, &elf_bytes[0x78..0xA8]);
    }

    // Fail - Spoofed e_phnum: only the rodata header is declared, but the
    // bytecode header after it would be valid if it were read.
    {
        let mut elf_bytes = elf_bytes.clone();
        elf_bytes[e_phnum] = 1;
        LittleEndian::write_u64(&mut elf_bytes[first_header + p_offset..], 0x78);
        LittleEndian::write_u64(&mut elf_bytes[second_header + p_offset..], 0x80);
        let err = load(&elf_bytes).unwrap_err();
        assert_eq!(err, ElfParserError::InvalidFileHeader);
    }
}

#[test]
fn test_load_and_verify() {
    let new_loader = |config: Config| {
        let mut loader = BuiltinProgram::new_loader(config);
        test_syscalls::SyscallString::register(&mut loader, "log").unwrap();
        test_syscalls::SyscallU64::register(&mut loader, "log_64").unwrap();
        Arc::new(loader)
    };
    let loaders = [
        loader(),
        loader_with_labels(),
        new_loader(Config {
            reject_broken_elfs: true,
            ..Config::default()
        }),
        new_loader(Config {
            enabled_sbpf_versions: SBPFVersion::V3..=SBPFVersion::V4,
            ..Config::default()
        }),
    ];

    let max_misalignment = 37;
    for entry in std::fs::read_dir("tests/elfs").unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "so") {
            continue;
        }
        let elf_bytes = std::fs::read(path).unwrap();

        // Truncate the ELF. In the small ones, break the headers one byte at a
        // time, and the rest one instruction at a time.
        let mut variants = vec![elf_bytes.clone()];
        for len in [
            0,
            63,
            64,
            120,
            176,
            elf_bytes.len() / 2,
            elf_bytes.len() - 1,
        ] {
            variants.push(elf_bytes[..len.min(elf_bytes.len())].to_vec());
        }
        let corrupted_offsets = if elf_bytes.len() <= 4096 {
            (0..elf_bytes.len().min(176))
                .chain((176..elf_bytes.len()).step_by(ebpf::INSN_SIZE))
                .collect()
        } else {
            vec![]
        };
        for offset in corrupted_offsets {
            let mut variant = elf_bytes.clone();
            variant[offset] ^= 0xFF;
            variants.push(variant);
        }

        let mut buffer =
            AlignedMemory::<{ ebpf::HOST_ALIGN }>::zero_filled(elf_bytes.len() + max_misalignment);
        for variant in &variants {
            for misalignment in [0, 1, max_misalignment] {
                let range = misalignment..misalignment + variant.len();
                buffer.as_slice_mut()[range.clone()].copy_from_slice(variant);
                let bytes = &buffer.as_slice()[range];
                for loader in &loaders {
                    let expected = ElfExecutable::load(bytes, loader.clone())
                        .map_err(EbpfError::from)
                        .and_then(|executable| {
                            executable.verify::<RequisiteVerifier>()?;
                            Ok(executable)
                        });
                    let result = load_and_verify::<RequisiteVerifier, _>(bytes, loader.clone())
                        .map(VerifiedElf::into_executable);
                    match (&expected, &result) {
                        (Ok(expected), Ok(result)) => {
                            assert_eq!(expected.get_sbpf_version(), result.get_sbpf_version());
                            assert_eq!(expected.get_text_bytes(), result.get_text_bytes());
                            assert_eq!(expected.get_ro_section(), result.get_ro_section());
                            assert_eq!(
                                expected.get_entrypoint_instruction_offset(),
                                result.get_entrypoint_instruction_offset()
                            );
                            assert_eq!(
                                expected.get_function_registry(),
                                result.get_function_registry()
                            );
                        }
                        _ => assert_eq!(
                            format!("{:?}", expected.as_ref().err()),
                            format!("{:?}", result.as_ref().err())
                        ),
                    }
                }
            }
        }
    }
}

#[test]
fn test_elf64_debug_long_symbol_fixtures() {
    for (path, expected_long_prefix, expect_too_long_placeholder) in [
        (
            "tests/elfs/long_symbol_name.so",
            "_ZN16long_symbol_name84a_function_whose_",
            true,
        ),
        (
            "tests/elfs/long_symbol_name_sbpfv0.so",
            "_ZN16long_symbol_name84a_function_whose_",
            true,
        ),
        (
            "tests/elfs/long_dynamic_symbol_name_sbpfv0.so",
            "a_syscall_whose_name_is_longer_than_the_",
            false,
        ),
    ] {
        let elf_bytes = std::fs::read(path).unwrap();
        let elf = Elf64::parse(&elf_bytes).unwrap();
        let rendered = format!("{elf:?}");
        assert!(rendered.contains(expected_long_prefix));
        if expect_too_long_placeholder {
            assert!(rendered.contains("<invalid symbol name:"));
        }
    }

    for entry in std::fs::read_dir("tests/elfs").unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "so") {
            continue;
        }
        let elf_bytes = std::fs::read(&path).unwrap();
        if let Ok(elf) = Elf64::parse(&elf_bytes) {
            let rendered = format!("{elf:?}");
            assert!(!rendered.is_empty());
        }
    }
}

#[test]
fn test_elf64_debug_malformed_sections_and_symbols() {
    let base = std::fs::read("tests/elfs/relative_call_sbpfv0.so").unwrap();

    let (
        comment_name_off,
        strtab_name_off,
        symtab_shdr_off,
        strtab_shdr_off,
        strtab_file_off,
        strtab_size,
        first_sym_off,
        first_st_name,
    ) = {
        let elf = Elf64::parse(&base).unwrap();
        let find_section = |target: &[u8]| {
            elf.section_header_table()
                .iter()
                .position(|shdr| elf.section_name(shdr.sh_name).ok() == Some(target))
                .unwrap()
        };
        let shdr_off = |index: usize| {
            elf.file_header().e_shoff as usize + index * std::mem::size_of::<Elf64Shdr>()
        };
        let shstrtab = &elf.section_header_table()[elf.file_header().e_shstrndx as usize];
        let comment_idx = find_section(b".comment");
        let strtab_idx = find_section(b".strtab");
        let symtab_idx = find_section(b".symtab");
        let strtab = &elf.section_header_table()[strtab_idx];
        let symtab_shdr = &elf.section_header_table()[symtab_idx];
        let symtab = elf.get_symbol_table_of_section(symtab_shdr).unwrap();
        let (sym_idx, sym) = symtab
            .iter()
            .enumerate()
            .find(|(_, s)| s.st_name != 0)
            .unwrap();
        (
            shstrtab.sh_offset as usize
                + elf.section_header_table()[comment_idx].sh_name as usize
                + 1,
            shstrtab.sh_offset as usize + strtab.sh_name as usize + 1,
            shdr_off(symtab_idx),
            shdr_off(strtab_idx),
            strtab.sh_offset as usize,
            strtab.sh_size as u32,
            symtab_shdr.sh_offset as usize + sym_idx * std::mem::size_of::<Elf64Sym>(),
            sym.st_name as usize,
        )
    };

    // Non-UTF-8 section name
    {
        let mut bytes = base.clone();
        bytes[comment_name_off] = 0xff;
        let elf = Elf64::parse(&bytes).unwrap();
        assert!(format!("{elf:?}").contains('\u{FFFD}'));
    }

    // Invalid `.symtab` sh_type
    {
        let mut bytes = base.clone();
        let off = symtab_shdr_off + std::mem::offset_of!(Elf64Shdr, sh_type);
        LittleEndian::write_u32(&mut bytes[off..off + 4], SHT_PROGBITS);
        let elf = Elf64::parse(&bytes).unwrap();
        assert!(format!("{elf:?}").contains("<invalid symbol table: invalid section header>"));
    }

    // Invalid `.symtab` sh_size
    {
        let mut bytes = base.clone();
        let off = symtab_shdr_off + std::mem::offset_of!(Elf64Shdr, sh_size);
        let orig_size = LittleEndian::read_u64(&bytes[off..off + 8]);
        LittleEndian::write_u64(&mut bytes[off..off + 8], orig_size - 1);
        let elf = Elf64::parse(&bytes).unwrap();
        assert!(format!("{elf:?}").contains("<invalid symbol table: invalid size>"));
    }

    // `.symtab` without `.strtab`
    {
        let mut bytes = base.clone();
        bytes[strtab_name_off] = b'x';
        let elf = Elf64::parse(&bytes).unwrap();
        assert!(format!("{elf:?}").contains("<invalid symbol name: no string table>"));
    }

    // Invalid `.strtab` sh_type
    {
        let mut bytes = base.clone();
        let off = strtab_shdr_off + std::mem::offset_of!(Elf64Shdr, sh_type);
        LittleEndian::write_u32(&mut bytes[off..off + 4], SHT_PROGBITS);
        let elf = Elf64::parse(&bytes).unwrap();
        assert!(format!("{elf:?}").contains("<invalid symbol name: invalid section header>"));
    }

    // Non-UTF-8 symbol name in `.strtab`
    {
        let mut bytes = base.clone();
        bytes[strtab_file_off + first_st_name] = 0xff;
        let elf = Elf64::parse(&bytes).unwrap();
        assert!(format!("{elf:?}").contains('\u{FFFD}'));
    }

    // Out-of-bounds `st_name` in `.symtab`
    {
        let mut bytes = base;
        let off = first_sym_off + std::mem::offset_of!(Elf64Sym, st_name);
        LittleEndian::write_u32(&mut bytes[off..off + 4], strtab_size + 1);
        let elf = Elf64::parse(&bytes).unwrap();
        assert!(format!("{elf:?}").contains("<invalid symbol name: value out of bounds>"));
    }
}
