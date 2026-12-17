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

//! Application use cases and ports for Kidobo.

pub mod asn;
pub mod bans;
pub mod blocklist;
pub mod configuration;
pub mod doctor;
pub mod error;
pub mod flush;
pub mod init;
pub mod inspection;
pub mod lookup;
pub mod paths;
pub mod ports;
pub mod preview;
pub mod source;
pub mod sync;
pub mod temporary_bans;

pub use error::AppError;
pub use kidobo_core::url_redaction;
