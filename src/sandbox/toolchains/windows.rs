//! Windows has no sandbox for a shell, so there is nothing to grant.

use std::path::PathBuf;

pub(super) fn system_programs() -> Vec<PathBuf> {
    Vec::new()
}

pub(super) fn system_information() -> Vec<PathBuf> {
    Vec::new()
}

pub(super) fn system_variables() -> Vec<(&'static str, String)> {
    Vec::new()
}
