//! Debugging aids for the code that `codegen` generates.
//!
//! There are two gates that need to be enabled before the debugging aids are enabled: the
//! `runtime-dev` compile-time feature must be enabled and the `SBPF_DEV_*` environment must be
//! setup such that the check can run.
//!
//! - `SBPF_DEV_STACK_CHECKS` (on unless `0`, `false`, `off` or `no`): traps in the generated
//!   code if the stack is misaligned for a call.
//! - `SBPF_DEV_CODE_DIR` (off unless set and not empty): the running code itself is generated
//!   into ELF files in that directory, so that the tools know its symbols in the running process:
//!   the supporting code, each interpreter and each JIT program (its code and its pc section) are
//!   generated into a private mapping of `sbpf-<pid>-<label>.elf`, with `<label>` being
//!   `supports`, `interpreter-<version>` or `jit-<n>`, which gets the ELF headers and the symbols
//!   once the code is final, see `image::DebugImage`. The directory must allow executable mappings
//!   (not `noexec`). `/proc/<pid>/maps` names the files on Linux. Those of the JIT programs stay on
//!   disk after the programs are dropped, as the record of them. Untested on Windows, which maps
//!   the files too.
//! - `SBPF_DEV_GDB_INTEGRATION` (on unless `0`, `false`, `off` or `no`): once the code is
//!   final, it is registered with the GDB JIT interface, so that `gdb` resolves the symbols without
//!   being told about any files.
//! - `SBPF_DEV_INSTRUCTION_SYMBOLS` (off unless `1`, `true`, `on` or `yes`): the JIT output has a
//!   symbol for each BPF instruction, rather than only for the functions of the executable, which
//!   is expensive for large programs.
//!
//! `runtime-dev` also provides the functions to look at the generated code with, see
//! [`supporting_code`], [`interpreter`], [`jit`], [`template`] and [`write_elf`].

#[cfg(feature = "runtime-dev")]
mod image;

#[cfg(feature = "runtime-dev")]
pub(crate) use image::Registration;
#[cfg(feature = "runtime-dev")]
pub(in crate::codegen) use image::{
    finish_interpreter, finish_jit, finish_supporting_code, DebugImage,
};
#[cfg(feature = "runtime-dev")]
pub use image::{
    interpreter, jit, supporting_code, template, write_elf, Region, RelocationInfo, Symbol,
    Template,
};

/// Which of the debugging aids are on, see the module documentation.
#[derive(Clone, Debug)]
pub(in crate::codegen) struct Options {
    /// `SBPF_DEV_STACK_CHECKS`.
    pub(in crate::codegen) stack_checks: bool,
    /// `SBPF_DEV_CODE_DIR`, the directory to generate the code into files in.
    #[cfg(feature = "runtime-dev")]
    pub(in crate::codegen) code_dir: Option<std::path::PathBuf>,
    /// `SBPF_DEV_GDB_INTEGRATION`.
    #[cfg(feature = "runtime-dev")]
    pub(in crate::codegen) gdb_integration: bool,
    /// `SBPF_DEV_INSTRUCTION_SYMBOLS`.
    #[cfg(feature = "runtime-dev")]
    pub(in crate::codegen) instruction_symbols: bool,
}

/// The `Options` of the process, read from the environment once, before anything is generated.
pub(in crate::codegen) fn options() -> &'static Options {
    static OPTIONS: std::sync::LazyLock<Options> = std::sync::LazyLock::new(|| Options {
        stack_checks: cfg!(feature = "runtime-dev") && env_flag("SBPF_DEV_STACK_CHECKS", true),
        #[cfg(feature = "runtime-dev")]
        code_dir: std::env::var_os("SBPF_DEV_CODE_DIR")
            .filter(|dir| !dir.is_empty())
            .map(std::path::PathBuf::from),
        #[cfg(feature = "runtime-dev")]
        gdb_integration: env_flag("SBPF_DEV_GDB_INTEGRATION", true),
        #[cfg(feature = "runtime-dev")]
        instruction_symbols: env_flag("SBPF_DEV_INSTRUCTION_SYMBOLS", false),
    });
    &OPTIONS
}

/// Whether the environment variable `name` turns its debugging aid on, or `default` if it is not
/// set.
///
/// # Panics
///
/// If the value is not one of the recognized ones, rather than guessing what was meant.
fn env_flag(name: &str, default: bool) -> bool {
    let Some(value) = std::env::var_os(name) else {
        return default;
    };
    match value.to_str().map(str::to_ascii_lowercase).as_deref() {
        Some("1" | "true" | "on" | "yes") => true,
        Some("0" | "false" | "off" | "no") => false,
        _ => panic!(
            "{} must be 0/1, false/true, off/on or no/yes, not {:?}",
            name, value
        ),
    }
}
