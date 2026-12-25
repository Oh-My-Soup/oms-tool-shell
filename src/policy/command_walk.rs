//! Shared shell simple-command walker used across all policy guards (`patterns`, `git_guard`,
//! `interceptor`, and `session_guard`) so grouping keywords, launchers, parameter defaults,
//! shell-fed here-documents/here-strings, and nested wrappers are traversed consistently in one
//! place (`CS-85`).

use std::ops::ControlFlow;

use super::{
    git_command,
    host_system::HostSystem,
    inline_code::{
        ShellCodeArg, find_shell_c_payload, find_su_command_payload, has_short_flag,
        is_long_option, shell_reads_program_from_stdin, short_flag_cluster,
    },
    launcher::{
        begins_compound_command, begins_with_named_group, env_split_string,
        is_grouping_or_shell_prefix_keyword, is_posix_shell, is_stdin_path, skip_launcher_prefix,
        split_assignment,
    },
    risk::AnalysisAccumulator,
    structure_scan::{PayloadSource, PipelineStage, scan_shell_structure},
    tokenizer::{
        ParameterSplitMode, ParenOperator, ShellToken, TokenizedStage,
        expand_unquoted_parameter_defaults, tokenize_stage,
    },
};

/// Maximum launcher unwrapping steps permitted in a single simple command (`CS-37`).
const MAX_LAUNCHER_STEPS: usize = 16;

/// Whether [`walk_simple_commands`] inspects every pipeline stage or skips stages consuming piped stdin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StageFilter {
    All,
    NonPipedOnly,
}

/// Options controlling how [`walk_simple_commands`] traverses pipelines, launchers, and wrappers.
#[derive(Debug, Clone, Copy)]
pub(super) struct WalkOptions {
    /// Fail-closed nesting limit: visiting a command at `depth >= max_depth` stops and marks
    /// [`WalkOutcome::depth_exceeded`].
    pub(super) max_depth: usize,
    /// Which pipeline stages to visit (`All` or `NonPipedOnly`).
    pub(super) stage_filter: StageFilter,
    /// When `true`, recursively walk `sh -c`, `eval`, `env -S`, `find -exec`, `su`/`runuser`,
    /// `script -c`, `flock -c`, `ssh`/`watch`/`parallel`, `trap`, `git` embedded commands/aliases,
    /// and here-documents/here-strings whose reading command is a shell.
    pub(super) descend_wrappers: bool,
    /// When `true`, recursively walk `alias name=body` right-hand sides.
    pub(super) descend_alias_bodies: bool,
    /// When `true`, unwrap all launcher prefixes (`env`, `timeout`, `sudo`, `command`, `time`, ...).
    /// When `false`, only strip assignments, grouping keywords, and named groups.
    pub(super) unwrap_launchers: bool,
}

/// Summary returned by [`walk_simple_commands`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct WalkOutcome {
    pub(super) depth_exceeded: bool,
}

/// One simple command slice yielded by [`walk_simple_commands`].
pub(super) struct WalkedCommand<'a> {
    /// All tokens of the current sub-part (before stripping prefixes or launchers).
    pub(super) full_tokens: &'a [ShellToken],
    /// Index of the current command head inside `full_tokens`.
    pub(super) head_idx: usize,
    /// Words of `full_tokens[head_idx..]`.
    pub(super) words: &'a [String],
    /// Raw trimmed text of the enclosing pipeline stage.
    pub(super) stage_text: &'a str,
    /// 0-based index of the stage within its pipeline (`> 0` receives piped stdin).
    pub(super) stage_idx: usize,
    /// 0-based index of the sub-part within the stage after splitting on grouping `)`.
    pub(super) part_idx: usize,
    /// Whether this part ended with a grouping `)` (used for POSIX `name()` detection).
    pub(super) has_closing_paren: bool,
    /// Whether this callback is the first visit for its simple-command slice (before unwrapping
    /// any launcher prefixes such as `env`, `sudo`, or `timeout`).
    pub(super) is_first_in_slice: bool,
    /// Current recursion depth (`0` for top-level commands).
    pub(super) depth: usize,
}

impl<'a> WalkedCommand<'a> {
    /// Tokens starting at `head_idx`.
    pub(super) fn command_tokens(&self) -> &'a [ShellToken] {
        self.full_tokens.get(self.head_idx..).unwrap_or_default()
    }

    /// Leading prefix tokens before `head_idx` (assignments, keywords, wrappers).
    pub(super) fn prefix_tokens(&self) -> &'a [ShellToken] {
        self.full_tokens.get(..self.head_idx).unwrap_or_default()
    }

    /// Normalized program name of the command head (basename on Unix, `.exe`-stripped on Windows).
    pub(super) fn program_name(&self) -> Option<std::borrow::Cow<'a, str>> {
        let head = self.words.first()?;
        Some(HostSystem::CURRENT.program_name(head))
    }

    /// Arguments following the command head.
    pub(super) fn args(&self) -> &'a [String] {
        self.words.get(1..).unwrap_or_default()
    }

    /// Argument tokens following the command head.
    pub(super) fn arg_tokens(&self) -> &'a [ShellToken] {
        self.command_tokens().get(1..).unwrap_or_default()
    }
}

/// Skip leading variable assignments, named compound headers (`function name {`, `for x do`),
/// and grouping/shell prefix keywords (`(`, `{`, `!`, `if`, `then`, `do`, ...), returning the
/// index of the first command-head word.
pub(super) fn skip_non_launcher_prefixes(words: &[String], start: usize) -> usize {
    let mut idx = start;
    while let Some(word) = words.get(idx) {
        if words.get(idx..).is_some_and(begins_with_named_group) {
            idx = idx.saturating_add(2);
            continue;
        }
        if split_assignment(word).is_some() || is_grouping_or_shell_prefix_keyword(word) {
            idx = idx.saturating_add(1);
            continue;
        }
        break;
    }
    idx
}

/// Returns `true` when `args` passed to POSIX `command` include `-v` or `-V` (a path query rather
/// than command execution).
pub(super) fn is_command_builtin_query(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| {
            short_flag_cluster(arg)
                .is_some_and(|cluster| cluster.contains('v') || cluster.contains('V'))
        })
}

/// Walk every simple command inside `command`, invoking `visit` in source order.
///
/// Returning [`ControlFlow::Break`] stops traversal immediately. If recursion reaches
/// `options.max_depth` or a single command chains more than `MAX_LAUNCHER_STEPS` launchers,
/// traversal stops and sets [`WalkOutcome::depth_exceeded`].
pub(super) fn walk_simple_commands<F>(
    command: &str,
    options: WalkOptions,
    acc: &mut AnalysisAccumulator,
    visit: F,
) -> WalkOutcome
where
    F: FnMut(WalkedCommand<'_>) -> ControlFlow<()>,
{
    let mut walker = CommandWalker {
        options,
        acc,
        outcome: WalkOutcome::default(),
        visit,
    };
    match walker.walk_command(command, 0) {
        ControlFlow::Continue(()) | ControlFlow::Break(()) => {}
    }
    if walker.acc.is_budget_exhausted() {
        walker.outcome.depth_exceeded = true;
    }
    walker.outcome
}

#[derive(Clone, Copy)]
struct SliceContext<'a> {
    stage_text: &'a str,
    stage_idx: usize,
    part_idx: usize,
    has_closing_paren: bool,
    depth: usize,
}

#[derive(Clone, Copy, Default)]
struct StageStdinRole {
    /// Whether this stage starts a POSIX shell (or dynamic command head) reading from stdin.
    reads_shell_stdin: bool,
    /// Whether this stage opens a compound command (`(`, `{`, `if`, `while`, ...) whose subsequent
    /// pipelines inherit stdin when fed by a pipe (e.g. `cat <<'EOF' | (cd sub && bash)`).
    starts_group: bool,
    /// Whether this stage has only compound-closing tokens (e.g. `}`, `)`, `fi`, `done`, `esac`)
    /// so redirections attached to it feed the enclosing compound command.
    is_compound_closer: bool,
}

struct CommandWalker<'a, F> {
    options: WalkOptions,
    acc: &'a mut AnalysisAccumulator,
    outcome: WalkOutcome,
    visit: F,
}

impl<F> CommandWalker<'_, F>
where
    F: FnMut(WalkedCommand<'_>) -> ControlFlow<()>,
{
    fn walk_command(&mut self, command: &str, depth: usize) -> ControlFlow<()> {
        if depth >= self.options.max_depth || !self.acc.charge(command.len()) {
            self.outcome.depth_exceeded = true;
            return ControlFlow::Break(());
        }
        let scan = scan_shell_structure(command, self.acc);
        if self.acc.is_budget_exhausted() {
            self.outcome.depth_exceeded = true;
            return ControlFlow::Break(());
        }
        let mut pipeline_roles: Vec<Vec<StageStdinRole>> = Vec::with_capacity(scan.pipelines.len());
        let mut pending_here_strings: Vec<(usize, usize, String)> = Vec::new();

        for (pipeline_idx, pipeline) in scan.pipelines.iter().enumerate() {
            let mut roles = Vec::with_capacity(pipeline.len());
            for (stage_idx, stage) in pipeline.iter().enumerate() {
                let trimmed = stage.text.trim();
                if trimmed.is_empty() {
                    roles.push(StageStdinRole::default());
                    continue;
                }
                let tokenized = tokenize_stage(stage);
                let mut role = classify_stage_stdin(&tokenized, self.acc.system);
                self.walk_tokenized_stage(trimmed, &tokenized, stage_idx, depth)?;
                if self.options.descend_wrappers {
                    for input in &tokenized.here_strings {
                        if !input.text.trim().is_empty() {
                            pending_here_strings.push((
                                pipeline_idx,
                                stage_idx,
                                input.text.clone(),
                            ));
                        }
                    }
                }

                if stage.text.contains("${") {
                    let mut seen_stages: Vec<PipelineStage> = Vec::new();
                    for split_mode in [
                        ParameterSplitMode::AllWords,
                        ParameterSplitMode::UnsetVariables,
                        ParameterSplitMode::EmptySetVariables,
                        ParameterSplitMode::SetVariables,
                    ] {
                        let expanded =
                            expand_unquoted_parameter_defaults(stage, split_mode, self.acc);
                        if expanded.diagnostics.hit_depth_limit || self.acc.is_budget_exhausted() {
                            self.outcome.depth_exceeded = true;
                            return ControlFlow::Break(());
                        }
                        let Some(expanded_stage) = expanded.stage else {
                            continue;
                        };
                        if expanded_stage == *stage || seen_stages.contains(&expanded_stage) {
                            continue;
                        }
                        let expanded_trimmed = expanded_stage.text.trim();
                        if !expanded_trimmed.is_empty() {
                            let expanded_tokenized = tokenize_stage(&expanded_stage);
                            let expanded_role =
                                classify_stage_stdin(&expanded_tokenized, self.acc.system);
                            role.reads_shell_stdin |= expanded_role.reads_shell_stdin;
                            role.starts_group |= expanded_role.starts_group;
                            self.walk_tokenized_stage(
                                expanded_trimmed,
                                &expanded_tokenized,
                                stage_idx,
                                depth,
                            )?;
                            if self.options.descend_wrappers {
                                for input in &expanded_tokenized.here_strings {
                                    if !input.text.trim().is_empty() {
                                        pending_here_strings.push((
                                            pipeline_idx,
                                            stage_idx,
                                            input.text.clone(),
                                        ));
                                    }
                                }
                            }
                        }
                        seen_stages.push(expanded_stage);
                    }
                }
                roles.push(role);
            }
            pipeline_roles.push(roles);
        }

        if self.options.descend_wrappers {
            for (pipeline_idx, stage_idx, text) in pending_here_strings {
                if scan.has_unclear_end
                    || owner_feeds_shell_stdin(&pipeline_roles, Some((pipeline_idx, stage_idx)))
                {
                    self.walk_command(&text, depth.saturating_add(1))?;
                }
            }
        }

        for payload in &scan.nested_payloads {
            let should_descend = match payload.source {
                PayloadSource::Commands => true,
                PayloadSource::Input => {
                    scan.has_unclear_end
                        || (self.options.descend_wrappers
                            && owner_feeds_shell_stdin(&pipeline_roles, payload.owner))
                }
            };
            if should_descend && !payload.text.trim().is_empty() {
                self.walk_command(&payload.text, depth.saturating_add(1))?;
            }
        }
        ControlFlow::Continue(())
    }

    fn walk_tokenized_stage(
        &mut self,
        stage_text: &str,
        tokenized: &TokenizedStage,
        stage_idx: usize,
        depth: usize,
    ) -> ControlFlow<()> {
        let mut parts = tokenized
            .tokens
            .split(|token| token.paren == ParenOperator::Group && token.text == ")")
            .enumerate()
            .peekable();
        let non_piped_only = self.options.stage_filter == StageFilter::NonPipedOnly;
        while let Some((part_idx, part)) = parts.next() {
            if non_piped_only && stage_idx > 0 && part_idx == 0 {
                continue;
            }
            let has_closing_paren = parts.peek().is_some() || tokenized.ends_with_paren;
            self.walk_slice(
                part,
                SliceContext {
                    stage_text,
                    stage_idx,
                    part_idx,
                    has_closing_paren,
                    depth,
                },
            )?;
        }
        if !non_piped_only || stage_idx == 0 {
            let mut starts = tokenized.ampersand_positions.iter().copied().peekable();
            while let Some(start) = starts.next() {
                let count = tokenized.tokens.len();
                let end = starts.peek().map_or(count, |next| count.min(*next));
                let slice = tokenized.tokens.get(start..end).unwrap_or_default();
                self.walk_slice(
                    slice,
                    SliceContext {
                        stage_text,
                        stage_idx,
                        part_idx: 1,
                        has_closing_paren: false,
                        depth,
                    },
                )?;
            }
        }
        ControlFlow::Continue(())
    }

    fn walk_slice(&mut self, tokens: &[ShellToken], ctx: SliceContext<'_>) -> ControlFlow<()> {
        if tokens.is_empty() {
            return ControlFlow::Continue(());
        }
        let words: Vec<String> = tokens.iter().map(|tok| tok.text.clone()).collect();
        let mut idx = 0usize;
        let mut yielded_any = false;
        let mut launcher_steps = 0usize;

        loop {
            let next_idx = skip_non_launcher_prefixes(&words, idx);
            let Some(head_word) = words.get(next_idx) else {
                // Even a slice containing only assignments/keywords (e.g. `__oms_x=1`) must be
                // visited once so callers inspecting prefix assignments see it.
                if !yielded_any {
                    (self.visit)(WalkedCommand {
                        full_tokens: tokens,
                        head_idx: next_idx,
                        words: &[],
                        stage_text: ctx.stage_text,
                        stage_idx: ctx.stage_idx,
                        part_idx: ctx.part_idx,
                        has_closing_paren: ctx.has_closing_paren,
                        is_first_in_slice: true,
                        depth: ctx.depth,
                    })?;
                }
                return ControlFlow::Continue(());
            };
            idx = next_idx;
            let cmd_words = words.get(idx..).unwrap_or_default();
            (self.visit)(WalkedCommand {
                full_tokens: tokens,
                head_idx: idx,
                words: cmd_words,
                stage_text: ctx.stage_text,
                stage_idx: ctx.stage_idx,
                part_idx: ctx.part_idx,
                has_closing_paren: ctx.has_closing_paren,
                is_first_in_slice: !yielded_any,
                depth: ctx.depth,
            })?;
            yielded_any = true;

            let bin = HostSystem::CURRENT.program_name(head_word);
            let args = cmd_words.get(1..).unwrap_or_default();

            if self.options.descend_alias_bodies && bin.as_ref() == "alias" {
                self.descend_alias_bodies(args, ctx.depth.saturating_add(1))?;
            }

            if self.options.descend_wrappers {
                self.descend_wrapper_payloads(bin.as_ref(), args, ctx)?;
            }

            if !self.options.unwrap_launchers {
                return ControlFlow::Continue(());
            }

            if bin.as_ref() == "command" && is_command_builtin_query(args) {
                return ControlFlow::Continue(());
            }

            if bin.as_ref() == "time" {
                let mut time_idx = idx.saturating_add(1);
                let mut consumed_posix = false;
                while let Some(flag) = words.get(time_idx) {
                    if flag == "-p" {
                        time_idx = time_idx.saturating_add(1);
                        consumed_posix = true;
                    } else if flag == "--" {
                        time_idx = time_idx.saturating_add(1);
                        consumed_posix = true;
                        break;
                    } else {
                        break;
                    }
                }
                if consumed_posix {
                    launcher_steps = launcher_steps.saturating_add(1);
                    if launcher_steps > MAX_LAUNCHER_STEPS {
                        self.outcome.depth_exceeded = true;
                        return ControlFlow::Break(());
                    }
                    idx = time_idx;
                    continue;
                }
            }

            if let Some(after_launcher) = skip_launcher_prefix(bin.as_ref(), &words, idx) {
                if self.options.descend_wrappers {
                    if bin.as_ref() == "flock" {
                        if let Some([flag, code, ..]) = words.get(after_launcher..) {
                            if flag == "-c" || flag == "--command" {
                                self.walk_command(code, ctx.depth.saturating_add(1))?;
                                return ControlFlow::Continue(());
                            }
                        }
                    }
                    if matches!(bin.as_ref(), "ssh" | "watch" | "parallel") {
                        let tail = words.get(after_launcher..).unwrap_or_default();
                        let inner = tail.strip_prefix(&[":::".to_owned()]).unwrap_or(tail);
                        if !inner.is_empty() {
                            self.walk_command(&inner.join(" "), ctx.depth.saturating_add(1))?;
                            return ControlFlow::Continue(());
                        }
                    }
                }
                if after_launcher > idx {
                    launcher_steps = launcher_steps.saturating_add(1);
                    if launcher_steps > MAX_LAUNCHER_STEPS {
                        self.outcome.depth_exceeded = true;
                        return ControlFlow::Break(());
                    }
                    idx = after_launcher;
                    continue;
                }
            }

            return ControlFlow::Continue(());
        }
    }

    fn descend_alias_bodies(&mut self, args: &[String], next_depth: usize) -> ControlFlow<()> {
        let mut after_double_dash = false;
        for arg in args {
            if !after_double_dash && arg == "--" {
                after_double_dash = true;
                continue;
            }
            if !after_double_dash && arg.starts_with('-') {
                continue;
            }
            if let Some((_, body)) = arg.split_once('=') {
                if !body.trim().is_empty() {
                    self.walk_command(body, next_depth)?;
                }
            }
        }
        ControlFlow::Continue(())
    }

    fn descend_wrapper_payloads(
        &mut self,
        bin: &str,
        args: &[String],
        ctx: SliceContext<'_>,
    ) -> ControlFlow<()> {
        let next_depth = ctx.depth.saturating_add(1);
        if is_posix_shell(bin) || bin == "script" {
            if let Some(ShellCodeArg::Code(code)) = find_shell_c_payload(args) {
                if !code.trim().is_empty() {
                    self.walk_command(code, next_depth)?;
                }
            }
            return ControlFlow::Continue(());
        }
        if bin == "eval" {
            let code = args
                .strip_prefix(&["--".to_owned()])
                .unwrap_or(args)
                .join(" ");
            if !code.trim().is_empty() {
                self.walk_command(&code, next_depth)?;
            }
            return ControlFlow::Continue(());
        }
        if bin == "env" {
            if let Some(code) = env_split_string(args) {
                self.walk_command(&format!("env {code}"), next_depth)?;
            }
            return ControlFlow::Continue(());
        }
        if matches!(bin, "su" | "runuser") {
            if let Some(code) = find_su_command_payload(args) {
                if !code.trim().is_empty() {
                    self.walk_command(code, next_depth)?;
                }
            }
            return ControlFlow::Continue(());
        }
        if bin == "trap" {
            if let Some(code) = args.iter().find(|arg| !arg.starts_with('-')) {
                if !code.trim().is_empty() {
                    self.walk_command(code, next_depth)?;
                }
            }
            return ControlFlow::Continue(());
        }
        if matches!(bin, "find" | "fd" | "fdfind") {
            self.walk_find_exec(bin, args, ctx, next_depth)?;
            return ControlFlow::Continue(());
        }
        if bin == "git" {
            for embedded in git_command::embedded_commands(args) {
                if !embedded.trim().is_empty() {
                    self.walk_command(&embedded, next_depth)?;
                }
            }
            for expanded_git in git_command::alias_expansions(args) {
                if !expanded_git.trim().is_empty() {
                    self.walk_command(&expanded_git, next_depth)?;
                }
            }
        }
        ControlFlow::Continue(())
    }

    fn walk_find_exec(
        &mut self,
        bin: &str,
        args: &[String],
        ctx: SliceContext<'_>,
        next_depth: usize,
    ) -> ControlFlow<()> {
        let mut rest = args;
        while let Some(action_idx) = rest.iter().position(|tok| {
            if bin == "find" {
                matches!(tok.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
            } else {
                matches!(tok.as_str(), "--exec" | "--exec-batch")
                    || short_flag_cluster(tok)
                        .and_then(|flags| flags.strip_suffix(['x', 'X']))
                        .is_some_and(|flags| {
                            !flags.contains(['C', 'E', 'S', 'c', 'd', 'e', 'j', 'o', 't'])
                        })
            }
        }) {
            rest = rest.get(action_idx.saturating_add(1)..).unwrap_or_default();
            let end = rest
                .iter()
                .position(|tok| matches!(tok.as_str(), ";" | "+"))
                .unwrap_or(rest.len());
            let (exec_cmd, after) = rest.split_at(end);
            if !exec_cmd.is_empty() {
                if next_depth >= self.options.max_depth {
                    self.outcome.depth_exceeded = true;
                    return ControlFlow::Break(());
                }
                let synth_tokens: Vec<ShellToken> = exec_cmd
                    .iter()
                    .map(|text| ShellToken {
                        text: text.clone(),
                        ..ShellToken::default()
                    })
                    .collect();
                self.walk_slice(
                    &synth_tokens,
                    SliceContext {
                        stage_text: ctx.stage_text,
                        stage_idx: ctx.stage_idx,
                        part_idx: 0,
                        has_closing_paren: false,
                        depth: next_depth,
                    },
                )?;
            }
            rest = after;
        }
        ControlFlow::Continue(())
    }
}

fn classify_stage_stdin(tokenized: &TokenizedStage, system: HostSystem) -> StageStdinRole {
    let is_compound_closer = tokenized.tokens.is_empty()
        || tokenized
            .tokens
            .iter()
            .all(|tok| matches!(tok.text.as_str(), "}" | ")" | "fi" | "done" | "esac"));
    let starts_group = tokenized
        .tokens
        .iter()
        .find(|tok| tok.text != "!")
        .is_some_and(|tok| begins_compound_command(&tok.text));
    let reads_shell_stdin = tokenized
        .tokens
        .split(|tok| tok.paren == ParenOperator::Group && tok.text == ")")
        .any(|part| slice_reads_shell_from_stdin(part, system, 0));
    StageStdinRole {
        reads_shell_stdin,
        starts_group,
        is_compound_closer,
    }
}

fn is_dynamic_command_head(token: &ShellToken) -> bool {
    token.has_var_expansion
        || token.has_unquoted_expansion
        || !token.hidden_parameters.is_empty()
        || (token.has_pattern && !matches!(token.text.as_str(), "[" | "[["))
}

fn sudo_or_doas_starts_shell(bin: &str, args: &[String]) -> bool {
    const SUDO_VALUE_SHORT_FLAGS: &[char] = &[
        'a', 'C', 'c', 'D', 'g', 'G', 'h', 'p', 'R', 'r', 'T', 't', 'U', 'u', 'w',
    ];
    if has_short_flag(args, 's', SUDO_VALUE_SHORT_FLAGS) {
        return true;
    }
    if bin == "sudo" && has_short_flag(args, 'i', SUDO_VALUE_SHORT_FLAGS) {
        return true;
    }
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        idx = idx.saturating_add(1);
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            continue;
        }
        if arg.starts_with("--") {
            let (opt_name, attached) = match arg.split_once('=') {
                Some((name, val)) => (name, Some(val)),
                None => (arg.as_str(), None),
            };
            if opt_name.len() >= 4
                && (is_long_option(opt_name, "--shell")
                    || (bin == "sudo" && is_long_option(opt_name, "--login")))
            {
                return true;
            }
            if attached.is_none()
                && [
                    "--auth-type",
                    "--chdir",
                    "--chroot",
                    "--close-from",
                    "--command",
                    "--command-timeout",
                    "--group",
                    "--host",
                    "--other-user",
                    "--prompt",
                    "--role",
                    "--type",
                    "--user",
                ]
                .iter()
                .any(|name| is_long_option(opt_name, name))
            {
                idx = idx.saturating_add(1);
            }
            continue;
        }
        if let Some(cluster) = short_flag_cluster(arg) {
            let prefix = cluster
                .split(SUDO_VALUE_SHORT_FLAGS)
                .next()
                .unwrap_or_default();
            if cluster.len() == prefix.len().saturating_add(1) {
                idx = idx.saturating_add(1);
            }
        }
    }
    false
}

enum SuStdinDisposition<'a> {
    InlineCommand,
    DirectCommand(usize),
    ShellArgs(&'a [String]),
}

fn classify_su_or_runuser<'a>(bin: &str, args: &'a [String]) -> SuStdinDisposition<'a> {
    const SHORT_VALUE_FLAGS: &[char] = &['s', 'g', 'G', 'w', 'u', 'C', 't'];
    const LONG_VALUE_FLAGS: &[&str] = &[
        "--shell",
        "--group",
        "--supp-group",
        "--whitelist-environment",
        "--user",
    ];
    if find_su_command_payload(args).is_some() {
        return SuStdinDisposition::InlineCommand;
    }
    let mut idx = 0usize;
    let mut has_runuser_u = false;
    let mut seen_user = false;
    while let Some(arg) = args.get(idx) {
        idx = idx.saturating_add(1);
        if arg == "--" {
            if has_runuser_u {
                return if idx < args.len() {
                    SuStdinDisposition::DirectCommand(idx)
                } else {
                    SuStdinDisposition::ShellArgs(&[])
                };
            }
            if seen_user {
                return SuStdinDisposition::ShellArgs(args.get(idx..).unwrap_or_default());
            }
            return SuStdinDisposition::ShellArgs(
                args.get(idx.saturating_add(1)..).unwrap_or_default(),
            );
        }
        if arg == "-" {
            continue;
        }
        if arg.starts_with("--") {
            let (opt_name, attached) = match arg.split_once('=') {
                Some((name, val)) => (name, Some(val)),
                None => (arg.as_str(), None),
            };
            if bin == "runuser" && is_long_option(opt_name, "--user") {
                has_runuser_u = true;
            }
            if attached.is_none()
                && LONG_VALUE_FLAGS
                    .iter()
                    .any(|name| is_long_option(opt_name, name))
            {
                idx = idx.saturating_add(1);
            }
            continue;
        }
        if arg.starts_with('-') {
            let cluster = arg.get(1..).unwrap_or_default();
            for (byte_pos, flag) in cluster.char_indices() {
                if bin == "runuser" && flag == 'u' {
                    has_runuser_u = true;
                }
                if SHORT_VALUE_FLAGS.contains(&flag) {
                    let after_flag = byte_pos.saturating_add(flag.len_utf8());
                    if after_flag == cluster.len() {
                        idx = idx.saturating_add(1);
                    }
                    break;
                }
            }
            continue;
        }
        let arg_pos = idx.saturating_sub(1);
        if has_runuser_u {
            return SuStdinDisposition::DirectCommand(arg_pos);
        }
        if seen_user {
            return SuStdinDisposition::ShellArgs(args.get(arg_pos..).unwrap_or_default());
        }
        seen_user = true;
    }
    SuStdinDisposition::ShellArgs(&[])
}

fn slice_reads_shell_from_stdin(
    tokens: &[ShellToken],
    system: HostSystem,
    mut launcher_steps: usize,
) -> bool {
    let words: Vec<String> = tokens.iter().map(|token| token.text.clone()).collect();
    let mut idx = 0usize;
    while let Some((word, args)) = words.get(idx..).and_then(<[String]>::split_first) {
        if words.get(idx..).is_some_and(begins_with_named_group) {
            idx = idx.saturating_add(2);
            continue;
        }
        if split_assignment(word).is_some() || is_grouping_or_shell_prefix_keyword(word) {
            idx = idx.saturating_add(1);
            continue;
        }
        // Dynamic command heads (`$SHELL`, `$(which sh)`, `/bin/?h`) may invoke any shell; fail
        // closed so attached here-documents and here-strings are always inspected (`CS-34`).
        if tokens.get(idx).is_some_and(is_dynamic_command_head) {
            return true;
        }
        let bin = system.program_name(word);
        if matches!(bin.as_ref(), "." | "source") {
            return args.first().is_some_and(|file| is_stdin_path(file));
        }
        if is_posix_shell(bin.as_ref()) {
            return shell_reads_program_from_stdin(args);
        }
        if bin.as_ref() == "eval" {
            return true;
        }
        if bin.as_ref() == "command" && is_command_builtin_query(args) {
            return false;
        }
        if matches!(bin.as_ref(), "su" | "runuser") {
            match classify_su_or_runuser(bin.as_ref(), args) {
                SuStdinDisposition::InlineCommand => return false,
                SuStdinDisposition::ShellArgs(shell_args) => {
                    return shell_reads_program_from_stdin(shell_args);
                }
                SuStdinDisposition::DirectCommand(offset) => {
                    let next_idx = idx.saturating_add(1).saturating_add(offset);
                    if next_idx >= words.len() {
                        return true;
                    }
                    launcher_steps = launcher_steps.saturating_add(1);
                    if launcher_steps > MAX_LAUNCHER_STEPS {
                        return true;
                    }
                    idx = next_idx;
                    continue;
                }
            }
        }
        if bin.as_ref() == "env" {
            if let Some(code) = env_split_string(args) {
                if launcher_steps >= MAX_LAUNCHER_STEPS {
                    return true;
                }
                let split_stage = PipelineStage {
                    text: code,
                    hidden_parameters: Vec::new(),
                };
                let split_tokens = tokenize_stage(&split_stage).tokens;
                return slice_reads_shell_from_stdin(
                    &split_tokens,
                    system,
                    launcher_steps.saturating_add(1),
                );
            }
        }
        if matches!(bin.as_ref(), "parallel" | "xargs") {
            return false;
        }
        if let Some(next_idx) = skip_launcher_prefix(bin.as_ref(), &words, idx) {
            launcher_steps = launcher_steps.saturating_add(1);
            if launcher_steps > MAX_LAUNCHER_STEPS {
                return true;
            }
            idx = next_idx;
            continue;
        }
        if matches!(bin.as_ref(), "sudo" | "doas") {
            return sudo_or_doas_starts_shell(bin.as_ref(), args);
        }
        return false;
    }
    false
}

/// Whether a here-document or here-string attached to `owner` feeds stdin into a shell.
fn owner_feeds_shell_stdin(
    pipeline_roles: &[Vec<StageStdinRole>],
    owner: Option<(usize, usize)>,
) -> bool {
    let Some((pipeline_idx, stage_idx)) = owner else {
        return false;
    };
    let Some(pipeline) = pipeline_roles.get(pipeline_idx) else {
        return false;
    };
    let Some(role) = pipeline.get(stage_idx) else {
        return false;
    };
    if role.reads_shell_stdin {
        return true;
    }
    // Downstream stage in the same pipeline reading piped output into a shell (e.g. `cat <<'EOF' | sh`),
    // or starting a compound group whose subsequent pipelines read stdin (e.g.
    // `cat <<'EOF' | (cd sub && bash)`).
    if let Some(tail) = pipeline.get(stage_idx.saturating_add(1)..) {
        if tail.iter().any(|stage| stage.reads_shell_stdin) {
            return true;
        }
        if tail.iter().any(|stage| stage.starts_group)
            && pipeline_roles
                .get(pipeline_idx.saturating_add(1)..)
                .is_some_and(|later| {
                    later
                        .iter()
                        .flat_map(|stages| stages.iter())
                        .any(|stage| stage.reads_shell_stdin)
                })
        {
            return true;
        }
    }
    // Compound-closing redirection (e.g. `{ bash; } <<'EOF'` or `(sh) <<< '...'`): check whether
    // an earlier stage inside the enclosing group reads commands from stdin.
    if role.is_compound_closer {
        return pipeline_roles.get(..=pipeline_idx).is_some_and(|prefix| {
            prefix
                .iter()
                .flat_map(|stages| stages.iter())
                .any(|stage| stage.reads_shell_stdin)
        });
    }
    false
}
