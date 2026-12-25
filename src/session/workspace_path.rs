//! Exhaustive translation of [`oms_platform_fs_safe::WorkspacePathError`] shared across session
//! working-directory confinement, `ShellTool::resolve_cwd`, and `.envrc` discovery (`CS-34`,
//! `CS-85`).

use oms_platform_fs_safe::WorkspacePathError;
use oms_sdk::SdkError;

/// Map every [`WorkspacePathError`] variant explicitly without a wildcard arm so new workspace
/// escape variants fail compilation here rather than silently downgrading to non-escape errors.
pub(crate) fn map_workspace_path_error(
    error: &WorkspacePathError,
    context: &str,
    on_non_escape: fn(String) -> SdkError,
) -> SdkError {
    match error {
        WorkspacePathError::OutsideRoot { .. }
        | WorkspacePathError::SymlinkEscape { .. }
        | WorkspacePathError::ParentTraversal
        | WorkspacePathError::HomeDirectory
        | WorkspacePathError::UnsupportedPrefix { .. }
        | WorkspacePathError::Unresolvable {
            is_symlink: true, ..
        } => SdkError::CapabilityDenied(format!("{context} escapes workspace root: {error}")),
        WorkspacePathError::RootNotAbsolute { .. }
        | WorkspacePathError::Empty
        | WorkspacePathError::ForbiddenCharacter
        | WorkspacePathError::ForbiddenName { .. }
        | WorkspacePathError::Unresolvable {
            is_symlink: false, ..
        }
        | WorkspacePathError::Inspection { .. } => {
            on_non_escape(format!("{context} could not be resolved: {error}"))
        }
    }
}
