//! Function definition validation and command-head alias expansion for persistent shell
//! session replay policy checks.

mod alias_expand;
mod function_scan;

use oms_sdk::SdkError;

pub(crate) use self::{
    alias_expand::expand_session_aliases,
    function_scan::{
        extract_posix_functions, parse_declare_f_functions, validate_and_extract_function,
    },
};

/// Strictly validate that `definition` is a single POSIX/Bash shell function definition for
/// `name` with syntax-balanced quotes, compound commands, here-documents, and braces, no blocked
/// control characters, and no trailing commands or redirections outside its closing `}`.
pub(crate) fn validate_function_definition(
    name: &str,
    definition: &str,
) -> Result<String, SdkError> {
    let (normalized, _) = validate_and_extract_function(name, definition)?;
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_function_definition_rejects_trailing_code_and_non_functions() {
        assert!(validate_function_definition("greet", "greet() { echo \"hi $1\"; }").is_ok());
        assert!(validate_function_definition("greet", "greet ()\n{\n  echo ok\n}\n").is_ok());
        assert!(validate_function_definition("greet", "rm -rf /").is_err());
        assert!(validate_function_definition("greet", "greet() { echo ok; }; rm -rf /").is_err());
        assert!(validate_function_definition("greet", "greet() { echo ok; } > /tmp/pwn").is_err());
        assert!(validate_function_definition("greet", "other() { echo ok; }").is_err());
        assert!(validate_function_definition("__oms_evil", "__oms_evil() { :; }").is_err());
    }
}
