#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::panic_in_result_fn,
        clippy::as_conversions,
        clippy::let_underscore_must_use,
        clippy::redundant_clone
    )
)]

//! Command-line composition, rendering, logging, and exit mapping for Kidobo.

mod cli;
pub mod error;
pub mod logging;

use std::process::ExitCode;

/// Runs the command-line application and returns its stable process exit status.
pub fn run() -> ExitCode {
    cli::run()
}
