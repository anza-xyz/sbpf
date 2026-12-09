//! Debugging aids for the code that `codegen` generates.
//!
//! There are two gates that need to be enabled before the debugging aids are enabled: the
//! `codegen-debug` compile-time feature must be enabled and the `SBPF_DEBUG_*` environment must be
//! setup such that the check can run.
//!
//! See [`Options`] for the list of debug checks that are available.

/// Which of the debugging aids are on, see the module documentation.
#[derive(Clone, Debug)]
pub(in crate::codegen) struct Options {
    /// `SBPF_DEBUG_STACK_CHECKS`.
    pub(in crate::codegen) stack_checks: bool,
}

/// The `Options` of the process, read from the environment once, before anything is generated.
pub(in crate::codegen) fn options() -> &'static Options {
    static OPTIONS: std::sync::LazyLock<Options> = std::sync::LazyLock::new(|| Options {
        stack_checks: cfg!(feature = "codegen-debug") && env_flag("SBPF_DEBUG_STACK_CHECKS", true),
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
