//! Finds inline code passed to a shell or script interpreter, as in `sh -c` and `perl -e`.

pub(super) enum ShellCodeArg<'a> {
    Code(&'a str),
    Missing,
}

impl<'a> ShellCodeArg<'a> {
    fn at(args: &'a [String], idx: usize) -> Self {
        args.get(idx).map_or(Self::Missing, |code| Self::Code(code))
    }
}

pub(super) fn find_shell_c_payload(args: &[String]) -> Option<ShellCodeArg<'_>> {
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if arg == "--" {
            break;
        }
        if arg == "-c" || arg == "--command" {
            return Some(ShellCodeArg::at(args, i + 1));
        }
        if let Some(rest) = arg.strip_prefix("--command=") {
            return Some(ShellCodeArg::Code(rest));
        }
        if short_flag_cluster(arg).is_some_and(|flags| flags.contains('c')) {
            return Some(ShellCodeArg::at(args, i + 1));
        }
        // Stop scanning options at first non-option positional.
        if !arg.starts_with('-') && !arg.starts_with('+') {
            break;
        }
        if matches!(
            arg.as_str(),
            "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file"
        ) {
            i += 2;
        } else {
            i += 1;
        }
    }
    None
}

pub(super) fn short_flag_cluster(arg: &str) -> Option<&str> {
    arg.strip_prefix('-')
        .filter(|flags| !flags.starts_with('-'))
}

pub(super) fn has_short_or_long_exec_flag(
    args: &[String],
    short_flags: &[char],
    long_flags: &[&str],
    value_taking_short_flags: &[char],
    value_taking_long_flags: &[&str],
) -> bool {
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if long_flags
            .iter()
            .any(|lf| arg == lf || arg.starts_with(&format!("{lf}=")))
        {
            return true;
        }
        if arg.starts_with("--") {
            let takes_next =
                !arg.contains('=') && value_taking_long_flags.iter().any(|vf| arg == vf);
            i += if takes_next { 2 } else { 1 };
            continue;
        }
        // Short flag cluster (e.g. `-W`, `-Wignore`, `-r`, `-uc`)
        let flag_chars: Vec<char> = arg.chars().skip(1).collect();
        let mut consumes_next = false;
        for (pos, flag) in flag_chars.iter().enumerate() {
            if short_flags.contains(flag) {
                return true;
            }
            if value_taking_short_flags.contains(flag) {
                // If this value-taking flag is the last char in the token (e.g. `-W ignore`),
                // the following argument belongs to this option rather than being a script file;
                // otherwise the remainder of this token is its attached value (e.g. `-Wignore`).
                if pos + 1 == flag_chars.len() {
                    consumes_next = true;
                }
                break;
            }
        }
        i += if consumes_next { 2 } else { 1 };
    }
    false
}
