#![allow(clippy::literal_string_with_formatting_args)]

use byteorder::{ByteOrder, LittleEndian};
use solana_sbpf::{
    assert_error, ebpf,
    elf::{ElfError, Executable},
    elf_parser::{
        consts::{ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, ELFOSABI_NONE, EM_BPF, ET_REL},
        types::{Elf64Ehdr, Elf64Phdr, Elf64Shdr},
        Elf64, ElfParserError, FileHeaderField, DEBUG_SYMBOL_NAME_LENGTH_MAXIMUM,
        SECTION_NAME_LENGTH_MAXIMUM,
    },
    memory_region::{AccessType, MemoryMapping, MemoryRegion},
    program::{BuiltinFunctionDefinition, BuiltinProgram, FunctionRegistry, SBPFVersion},
    test_syscalls,
    test_utils::TestContextObject,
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
    let expected_result = |offset: usize| -> Result<(), ElfParserError> {
        let field = match offset {
            0..4 => FileHeaderField::EiMag,
            4 => FileHeaderField::EiClass,
            5 => FileHeaderField::EiData,
            6 => FileHeaderField::EiVersion,
            7 => FileHeaderField::EiOsabi,
            8 => FileHeaderField::EiAbiversion,
            9..16 => FileHeaderField::EiPad,
            18..20 => FileHeaderField::EMachine,
            20..24 => FileHeaderField::EVersion,
            24..32 => FileHeaderField::EEntry,
            32..40 => FileHeaderField::EPhoff,
            52..54 => FileHeaderField::EEhsize,
            54..56 => FileHeaderField::EPhentsize,
            56..58 => FileHeaderField::EPhnum,
            _ => return Ok(()),
        };
        Err(ElfParserError::InvalidFileHeader(field))
    };
    for offset in 0..std::mem::size_of::<Elf64Ehdr>() {
        let mut elf_bytes = elf_bytes.clone();
        elf_bytes[offset] = 0xAF;
        let result = ElfExecutable::load_with_strict_parser(&elf_bytes, loader.clone()).map(|_| ());
        assert_eq!(result, expected_result(offset), "offset {offset}");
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
        assert_eq!(
            err,
            ElfParserError::InvalidFileHeader(FileHeaderField::EPhnum)
        );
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

/// Mutates one field of an ELF file header.
type CorruptHeader = fn(&mut Elf64Ehdr);

fn write_file_header(elf_bytes: &[u8], header: Elf64Ehdr) -> Vec<u8> {
    let mut bytes = elf_bytes.to_vec();
    unsafe { std::ptr::write_unaligned(bytes.as_mut_ptr().cast::<Elf64Ehdr>(), header) };
    bytes
}

#[test]
fn test_strict_header_names_invalid_field() {
    let elf_bytes = std::fs::read("tests/elfs/strict_header.so").expect("failed to read elf file");
    let loader = loader();
    let header = Elf64::parse_file_header(&elf_bytes).unwrap().1.clone();

    let cases: [(CorruptHeader, FileHeaderField, &str); 16] = [
        (
            |h| h.e_ident.ei_mag = *b"\x7fELG",
            FileHeaderField::EiMag,
            "EI_MAG",
        ),
        (
            |h| h.e_ident.ei_class = ELFCLASS32,
            FileHeaderField::EiClass,
            "EI_CLASS",
        ),
        (
            |h| h.e_ident.ei_data = ELFDATA2MSB,
            FileHeaderField::EiData,
            "EI_DATA",
        ),
        (
            |h| h.e_ident.ei_version = 2,
            FileHeaderField::EiVersion,
            "EI_VERSION",
        ),
        (
            |h| h.e_ident.ei_osabi = 1,
            FileHeaderField::EiOsabi,
            "EI_OSABI",
        ),
        (
            |h| h.e_ident.ei_abiversion = 1,
            FileHeaderField::EiAbiversion,
            "EI_ABIVERSION",
        ),
        (
            |h| h.e_ident.ei_pad[6] = 1,
            FileHeaderField::EiPad,
            "EI_PAD",
        ),
        (|h| h.e_machine = 42, FileHeaderField::EMachine, "e_machine"),
        (|h| h.e_version = 2, FileHeaderField::EVersion, "e_version"),
        (|h| h.e_phoff = 0x48, FileHeaderField::EPhoff, "e_phoff"),
        (|h| h.e_ehsize = 0x41, FileHeaderField::EEhsize, "e_ehsize"),
        (
            |h| h.e_phentsize = 0x39,
            FileHeaderField::EPhentsize,
            "e_phentsize",
        ),
        (|h| h.e_phnum = 0, FileHeaderField::EPhnum, "e_phnum"),
        (|h| h.e_phnum = u16::MAX, FileHeaderField::EPhnum, "e_phnum"),
        (|h| h.e_entry += 1, FileHeaderField::EEntry, "e_entry"),
        (|h| h.e_entry = 0, FileHeaderField::EEntry, "e_entry"),
    ];
    for (corrupt, field, name) in cases {
        let mut header = header.clone();
        corrupt(&mut header);
        let bytes = write_file_header(&elf_bytes, header);
        let err = ElfExecutable::load_with_strict_parser(&bytes, loader.clone()).unwrap_err();
        assert_eq!(err, ElfParserError::InvalidFileHeader(field));
        let message = err.to_string();
        assert!(
            message.starts_with("invalid file header: ") && message.contains(name),
            "{}",
            message
        );
    }
}

#[test]
fn test_lenient_header_names_invalid_field() {
    let elf_bytes = std::fs::read("tests/elfs/relative_call_sbpfv0.so").unwrap();
    let header = Elf64::parse(&elf_bytes).unwrap().file_header().clone();

    let cases: [(CorruptHeader, FileHeaderField); 9] = [
        (|h| h.e_ident.ei_mag = *b"\x7fELG", FileHeaderField::EiMag),
        (
            |h| h.e_ident.ei_class = ELFCLASS32,
            FileHeaderField::EiClass,
        ),
        (|h| h.e_ident.ei_data = ELFDATA2MSB, FileHeaderField::EiData),
        (|h| h.e_ident.ei_version = 2, FileHeaderField::EiVersion),
        (|h| h.e_version = 2, FileHeaderField::EVersion),
        (|h| h.e_ehsize = 0x41, FileHeaderField::EEhsize),
        (|h| h.e_phentsize = 0x39, FileHeaderField::EPhentsize),
        (|h| h.e_shentsize = 0x41, FileHeaderField::EShentsize),
        (|h| h.e_shstrndx = h.e_shnum, FileHeaderField::EShstrndx),
    ];
    for (corrupt, field) in cases {
        let mut header = header.clone();
        corrupt(&mut header);
        let bytes = write_file_header(&elf_bytes, header);
        assert_eq!(
            Elf64::parse(&bytes).unwrap_err(),
            ElfParserError::InvalidFileHeader(field)
        );
        assert_eq!(
            ElfExecutable::load(&bytes, loader()).unwrap_err(),
            ElfError::FailedToParse(format!("invalid file header: {field}"))
        );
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
                s3.sh_addr + s3.sh_size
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
                s3.sh_addr + s3.sh_size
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
