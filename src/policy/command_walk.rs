//! Shared shell simple-command walker used across all policy guards (`patterns`, `git_guard`,
//! `interceptor`, and `session_guard`) so grouping keywords, launchers, parameter defaults,
//! shell-fed here-documents/here-strings, and nested wrappers are traversed consistently in one
//! place (`CS-85`).

use std::ops::ControlFlow;

use super::{
    git_command,
    host_system::HostSystem,
    inline_code::{
        ShellCodeArg, find_shell_c_payload, has_short_flag, is_long_option, script_commands,
        shell_reads_program_from_stdin, short_flag_cluster, su_commands, trap_command,
    },
    launcher::{
        begins_compound_command, begins_with_named_group, env_split_string,
        is_grouping_or_shell_prefix_keyword, is_posix_shell, is_variable_name,
        skip_launcher_prefix, sources_stdin, split_assignment,
    },
    risk::{AnalysisAccumulator, TOO_LONG, UNCLEAR_END},
    simple_command::{
        evaluates_subscripts, raw_subscript_texts, subscript_slice_texts, subscript_token_texts,
    },
    structure_scan::{
        PayloadSource, PipelineStage, ShellScan, ansi_quote_readings, scan_expansions,
        scan_shell_structure,
    },
    tokenizer::{
        ParameterSplitMode, ParenOperator, ShellToken, TokenizedStage, expand_unquoted_ifs,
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
    /// Whether the walk stopped, because the command is nested too deeply or too long.
    pub(super) depth_exceeded: bool,
    /// Whether part of the command was not read with certainty, because the walk stopped, or because
    /// a quote, a substitution or a here-document has no clear end. That part could do anything, so
    /// a policy has to refuse it.
    pub(super) is_incomplete: bool,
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

/// Returns `true` when the options of POSIX `command` include `-v` or `-V` (a path query rather
/// than command execution). Behind the first operand, they are options of the program.
pub(super) fn is_command_builtin_query(args: &[String]) -> bool {
    args.iter()
        .map_while(|arg| short_flag_cluster(arg))
        .any(|cluster| cluster.contains(['v', 'V']))
}

/// Walk every simple command inside `command`, invoking `visit` in source order.
///
/// Returning [`ControlFlow::Break`] stops traversal immediately. If recursion reaches
/// `options.max_depth` or a single command chains more than `MAX_LAUNCHER_STEPS` launchers,
/// traversal stops and sets [`WalkOutcome::depth_exceeded`]. A part without a clear end only sets
/// [`WalkOutcome::is_incomplete`], and the commands around it are still visited.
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
        depth_exceeded: false,
        may_end_open: false,
        visit,
    };
    match walker.walk_command(command, PayloadSource::Commands, 0) {
        ControlFlow::Continue(()) | ControlFlow::Break(()) => {}
    }
    WalkOutcome {
        depth_exceeded: walker.depth_exceeded || walker.acc.is_budget_exhausted(),
        is_incomplete: walker.acc.has_reached_limit(),
    }
}

#[derive(Clone, Copy)]
struct SliceContext<'a> {
    stage_text: &'a str,
    stage_idx: usize,
    part_idx: usize,
    has_closing_paren: bool,
    depth: usize,
}

/// What a stage does with its standard input.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum StdinUse {
    /// It is data, or not read at all.
    #[default]
    Data,
    /// The program is only known when it runs, so it can be a shell.
    Unknown,
    /// A shell runs it.
    Commands,
}

#[derive(Clone, Copy, Default)]
struct StageStdinRole {
    stdin_use: StdinUse,
    /// Whether this stage opens a compound command (`(`, `{`, `if`, `while`, ...) whose subsequent
    /// pipelines inherit stdin when fed by a pipe (e.g. `cat <<'EOF' | (cd sub && bash)`).
    starts_group: bool,
    /// Whether this stage has only compound-closing tokens (e.g. `}`, `)`, `fi`, `done`, `esac`)
    /// so redirections attached to it feed the enclosing compound command.
    is_compound_closer: bool,
    /// Whether this stage has a part of a compound command or function, or an `exec`. Those pass
    /// input and output from one pipeline to another, as in `{ cat <<'EOF'; } | bash`.
    joins_pipelines: bool,
}

impl StageStdinRole {
    fn may_run_stdin(self) -> bool {
        self.stdin_use != StdinUse::Data
    }

    /// Add what another form of the same stage does.
    fn merge(&mut self, other: Self) {
        self.stdin_use = self.stdin_use.max(other.stdin_use);
        self.starts_group |= other.starts_group;
        self.joins_pipelines |= other.joins_pipelines;
    }
}

/// `(pipeline_idx, stage_idx)` of a stage in a scan.
type StagePosition = (usize, usize);

/// What the stages of a scan do with their input.
#[derive(Default)]
struct StdinRoles {
    pipelines: Vec<Vec<StageStdinRole>>,
    /// Index of the first pipeline with a stage that may run its input.
    first_shell: Option<usize>,
    /// Index of the last one.
    last_shell: Option<usize>,
    /// Whether a shell can get the input of any stage. Which group, function or `exec` hands it to
    /// which pipeline is not followed. An unknown program only counts behind a pipe, because
    /// scripts often start one somewhere, as in `"$CC" file.c`.
    is_joined_to_shell: bool,
}

impl StdinRoles {
    fn new(pipelines: Vec<Vec<StageStdinRole>>) -> Self {
        let may_run = |stages: &Vec<StageStdinRole>| stages.iter().any(|role| role.may_run_stdin());
        let has_shell = pipelines.iter().any(|stages| {
            stages.iter().enumerate().any(|(idx, role)| {
                role.stdin_use == StdinUse::Commands || (idx > 0 && role.may_run_stdin())
            })
        });
        let joins_pipelines = pipelines.iter().flatten().any(|role| role.joins_pipelines);
        Self {
            first_shell: pipelines.iter().position(may_run),
            last_shell: pipelines.iter().rposition(may_run),
            is_joined_to_shell: has_shell && joins_pipelines,
            pipelines,
        }
    }

    /// Whether a here-document or here-string attached to `owner` feeds stdin into a shell.
    fn feeds_shell(&self, owner: Option<StagePosition>) -> bool {
        let Some((pipeline_idx, stage_idx)) = owner else {
            return false;
        };
        let stages = self.pipelines.get(pipeline_idx);
        let Some((role, tail)) = stages
            .and_then(|stages| stages.get(stage_idx..))
            .and_then(<[StageStdinRole]>::split_first)
        else {
            return false;
        };

        // Its own stage, or a downstream stage reading piped output (e.g. `cat <<'EOF' | sh`).
        let is_read = role.may_run_stdin() || tail.iter().any(|stage| stage.may_run_stdin());
        // A downstream compound group whose subsequent pipelines read stdin (e.g.
        // `cat <<'EOF' | (cd sub && bash)`).
        let is_read_in_group = tail.iter().any(|stage| stage.starts_group)
            && self.last_shell.is_some_and(|last| last > pipeline_idx);
        // A compound-closing redirection (e.g. `{ bash; } <<'EOF'` or `(sh) <<< '...'`), with an
        // earlier stage that reads commands from stdin.
        let is_read_before =
            role.is_compound_closer && self.first_shell.is_some_and(|first| first <= pipeline_idx);
        is_read || is_read_in_group || is_read_before || self.is_joined_to_shell
    }
}

struct CommandWalker<'a, F> {
    options: WalkOptions,
    acc: &'a mut AnalysisAccumulator,
    depth_exceeded: bool,
    /// Whether the text is one of several readings, which may also be the one of a shell that only
    /// reports an error for it.
    may_end_open: bool,
    visit: F,
}

impl<F> CommandWalker<'_, F>
where
    F: FnMut(WalkedCommand<'_>) -> ControlFlow<()>,
{
    /// Stop, because the rest of the command is not read.
    fn stop_at_limit<T>(&mut self) -> ControlFlow<(), T> {
        self.depth_exceeded = true;
        self.acc.reach_limit(TOO_LONG);
        ControlFlow::Break(())
    }

    fn check_limits(&mut self, text: &str, depth: usize) -> ControlFlow<()> {
        if depth >= self.options.max_depth || !self.acc.charge(text.len()) {
            return self.stop_at_limit();
        }
        ControlFlow::Continue(())
    }

    /// Walk a text that a shell runs, or one that it runs only if it is a command at all. In the
    /// second case, a quote without an end is no reason to refuse it.
    fn walk_command(
        &mut self,
        command: &str,
        source: PayloadSource,
        depth: usize,
    ) -> ControlFlow<()> {
        self.check_limits(command, depth)?;
        let scan = scan_shell_structure(command, self.acc);
        if self.acc.is_budget_exhausted() {
            return self.stop_at_limit();
        }
        if !scan.escaped_quotes.is_empty() {
            return self.walk_ansi_quote_readings(command, &scan.escaped_quotes, source, depth);
        }

        let is_unclear = scan.has_unclear_end && !(self.may_end_open && scan.is_only_open);
        if is_unclear && source == PayloadSource::Commands {
            self.acc.reach_limit(UNCLEAR_END);
        }

        let mut pipelines: Vec<Vec<StageStdinRole>> = Vec::with_capacity(scan.pipelines.len());
        let mut here_strings: Vec<(StagePosition, String)> = Vec::new();
        for (pipeline_idx, pipeline) in scan.pipelines.iter().enumerate() {
            let mut roles = Vec::with_capacity(pipeline.len());
            for (stage_idx, stage) in pipeline.iter().enumerate() {
                let position = (pipeline_idx, stage_idx);
                roles.push(self.walk_stage(stage, position, &mut here_strings, depth)?);
            }
            pipelines.push(roles);
        }

        let roles = StdinRoles::new(pipelines);
        self.walk_here_strings(&here_strings, &scan, &roles, depth)?;
        self.walk_payloads(&scan, &roles, depth)?;
        self.walk_array_subscripts(&scan, depth)
    }

    /// Walk a command that contains quotes such as `$'it\'s'`. For a shell that does not know them,
    /// the quote ends at the `\'`, and other parts of the command are quoted.
    fn walk_ansi_quote_readings(
        &mut self,
        command: &str,
        escaped_quotes: &[usize],
        source: PayloadSource,
        depth: usize,
    ) -> ControlFlow<()> {
        let next_depth = depth.saturating_add(1);
        let [known, unknown] = ansi_quote_readings(command, escaped_quotes, self.acc);
        self.walk_command(&known, source, next_depth)?;

        let could_end_open = std::mem::replace(&mut self.may_end_open, true);
        let flow = self.walk_command(&unknown, source, next_depth);
        self.may_end_open = could_end_open;
        flow
    }

    /// Walk a stage, and each form that it can take once the shell splits its unquoted `${...}`.
    fn walk_stage(
        &mut self,
        stage: &PipelineStage,
        position: StagePosition,
        here_strings: &mut Vec<(StagePosition, String)>,
        depth: usize,
    ) -> ControlFlow<(), StageStdinRole> {
        let mut role = self.walk_stage_form(stage, position, here_strings, depth)?;
        if !stage.text.contains("${") {
            return ControlFlow::Continue(role);
        }

        let mut seen_stages: Vec<PipelineStage> = Vec::new();
        for split_mode in [
            ParameterSplitMode::AllWords,
            ParameterSplitMode::UnsetVariables,
            ParameterSplitMode::EmptySetVariables,
            ParameterSplitMode::SetVariables,
        ] {
            let expanded = expand_unquoted_parameter_defaults(stage, split_mode, self.acc);
            if expanded.diagnostics.hit_depth_limit || self.acc.is_budget_exhausted() {
                return self.stop_at_limit();
            }

            let Some(form) = expanded.stage else {
                continue;
            };
            if form == *stage || seen_stages.contains(&form) {
                continue;
            }

            role.merge(self.walk_stage_form(&form, position, here_strings, depth)?);
            seen_stages.push(form);
        }
        ControlFlow::Continue(role)
    }

    fn walk_stage_form(
        &mut self,
        stage: &PipelineStage,
        position: StagePosition,
        here_strings: &mut Vec<(StagePosition, String)>,
        depth: usize,
    ) -> ControlFlow<(), StageStdinRole> {
        let trimmed = stage.text.trim();
        if trimmed.is_empty() {
            return ControlFlow::Continue(StageStdinRole::default());
        }

        let tokenized = tokenize_stage(stage);
        let (_, stage_idx) = position;
        self.walk_tokenized_stage(trimmed, &tokenized, stage_idx, depth)?;
        if tokenized.tokens.iter().any(|token| token.has_unquoted_ifs) {
            let expanded = expand_unquoted_ifs(stage, self.acc);
            self.walk_command(&expanded, PayloadSource::Input, depth.saturating_add(1))?;
        }

        self.walk_redirections(&tokenized, depth)?;
        let texts = tokenized.here_strings.iter().map(|input| &input.text);
        here_strings.extend(
            texts
                .filter(|text| !text.trim().is_empty())
                .map(|text| (position, text.clone())),
        );
        ControlFlow::Continue(classify_stage_stdin(stage, &tokenized, self.acc.system))
    }

    /// Walk the substitutions in the words around a redirection operator, where the shell runs them
    /// in spite of quotes, as in `{fd['$(command)']}>file` and `>&'$(command)'`.
    fn walk_redirections(&mut self, tokenized: &TokenizedStage, depth: usize) -> ControlFlow<()> {
        self.walk_subscript_tokens(&tokenized.named_descriptors, depth)?;
        for file in &tokenized.output_files {
            for text in subscript_slice_texts(file, 0, file.text.len(), self.acc) {
                self.walk_expansions(&text, depth.saturating_add(1))?;
            }
        }
        ControlFlow::Continue(())
    }

    fn walk_here_strings(
        &mut self,
        here_strings: &[(StagePosition, String)],
        scan: &ShellScan,
        roles: &StdinRoles,
        depth: usize,
    ) -> ControlFlow<()> {
        if !self.options.descend_wrappers {
            return ControlFlow::Continue(());
        }

        for (position, text) in here_strings {
            if let Some(source) = input_source(scan, roles, Some(*position)) {
                self.walk_command(text, source, depth.saturating_add(1))?;
            }
        }
        ControlFlow::Continue(())
    }

    fn walk_payloads(
        &mut self,
        scan: &ShellScan,
        roles: &StdinRoles,
        depth: usize,
    ) -> ControlFlow<()> {
        for payload in &scan.nested_payloads {
            let source = match payload.source {
                PayloadSource::Commands => Some(PayloadSource::Commands),
                PayloadSource::Input if self.options.descend_wrappers => {
                    input_source(scan, roles, payload.owner)
                }
                PayloadSource::Input => scan.has_unclear_end.then_some(PayloadSource::Input),
            };
            let Some(source) = source.filter(|_| !payload.text.trim().is_empty()) else {
                continue;
            };
            self.walk_command(&payload.text, source, depth.saturating_add(1))?;
        }
        ControlFlow::Continue(())
    }

    /// Walk the substitutions in array subscripts and arithmetic, where quotes do not protect them.
    fn walk_array_subscripts(&mut self, scan: &ShellScan, depth: usize) -> ControlFlow<()> {
        for subscript in &scan.array_subscripts {
            for text in raw_subscript_texts(subscript, self.acc) {
                self.walk_expansions(&text, depth.saturating_add(1))?;
            }
        }
        ControlFlow::Continue(())
    }

    /// Walk the substitutions in a text that is no command, but that the shell expands.
    fn walk_expansions(&mut self, text: &str, depth: usize) -> ControlFlow<()> {
        self.check_limits(text, depth)?;
        let scan = scan_expansions(text, self.acc);
        if scan.has_unclear_end {
            self.acc.reach_limit(UNCLEAR_END);
        }
        self.walk_payloads(&scan, &StdinRoles::default(), depth)?;
        self.walk_array_subscripts(&scan, depth)
    }

    /// Walk the substitutions in the subscripts of the words that a builtin evaluates.
    fn walk_subscript_tokens(&mut self, tokens: &[ShellToken], depth: usize) -> ControlFlow<()> {
        for token in tokens {
            for text in subscript_token_texts(token, self.acc) {
                self.walk_expansions(&text, depth.saturating_add(1))?;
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

    /// Walk one command, and also what is left of it if its unquoted expansions are empty, as in
    /// `git $(true) push`.
    fn walk_slice(&mut self, tokens: &[ShellToken], ctx: SliceContext<'_>) -> ControlFlow<()> {
        self.walk_words(tokens, ctx)?;
        if !tokens.iter().any(can_vanish) {
            return ControlFlow::Continue(());
        }

        self.walk_words(&without_vanishing(tokens), ctx)
    }

    fn walk_words(&mut self, tokens: &[ShellToken], ctx: SliceContext<'_>) -> ControlFlow<()> {
        if tokens.is_empty() {
            return ControlFlow::Continue(());
        }
        let words: Vec<String> = tokens.iter().map(|tok| tok.text.clone()).collect();
        let is_array_open = |token: &ShellToken| token.paren == ParenOperator::ArrayOpen;
        if let Some(open) = tokens.iter().position(is_array_open) {
            // A subscript in `name=([0 + 1]=value)` can have several words.
            let items = ShellToken {
                text: words.get(open..).unwrap_or_default().join(" "),
                ..ShellToken::default()
            };
            self.walk_subscript_tokens(&[items], ctx.depth)?;
        }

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

            if evaluates_subscripts(bin.as_ref()) {
                let arg_tokens = tokens.get(idx.saturating_add(1)..).unwrap_or_default();
                self.walk_subscript_tokens(arg_tokens, ctx.depth)?;
            }

            if self.options.descend_alias_bodies && bin.as_ref() == "alias" {
                self.descend_alias_bodies(args, ctx.depth)?;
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

            // The words behind the text belong to it, and none of them is a program of its own.
            let env_code = (bin.as_ref() == "env" && self.options.descend_wrappers)
                .then(|| env_split_string(args))
                .flatten();
            if let Some(code) = env_code {
                return self.walk_nested(&format!("env {code}"), ctx.depth);
            }

            let after_time = (bin.as_ref() == "time")
                .then(|| skip_time_options(&words, idx))
                .flatten();
            let next_idx = after_time.or_else(|| skip_launcher_prefix(bin.as_ref(), &words, idx));
            let Some(next_idx) = next_idx else {
                return ControlFlow::Continue(());
            };

            let code = launcher_code(bin.as_ref(), words.get(next_idx..).unwrap_or_default());
            if let Some(code) = code.filter(|_| self.options.descend_wrappers) {
                return self.walk_nested(&code, ctx.depth);
            }

            launcher_steps = launcher_steps.saturating_add(1);
            if launcher_steps > MAX_LAUNCHER_STEPS {
                return self.stop_at_limit();
            }
            idx = next_idx;
        }
    }

    /// Walk the text of a command that another one runs.
    fn walk_nested(&mut self, code: &str, depth: usize) -> ControlFlow<()> {
        if code.trim().is_empty() {
            return ControlFlow::Continue(());
        }
        self.walk_command(code, PayloadSource::Commands, depth.saturating_add(1))
    }

    fn descend_alias_bodies(&mut self, args: &[String], depth: usize) -> ControlFlow<()> {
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
                self.walk_nested(body, depth)?;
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
        let depth = ctx.depth;
        match bin {
            "script" => {
                for code in script_commands(args) {
                    self.walk_nested(&code, depth)?;
                }
            }
            "eval" => {
                let words = args.strip_prefix(&["--".to_owned()]).unwrap_or(args);
                self.walk_nested(&words.join(" "), depth)?;
            }
            "su" | "runuser" => {
                for code in su_commands(args) {
                    self.walk_nested(code, depth)?;
                }
            }
            "trap" => {
                if let Some(code) = trap_command(args) {
                    self.walk_nested(code, depth)?;
                }
            }
            "find" | "fd" | "fdfind" => {
                self.walk_find_exec(bin, args, ctx, depth.saturating_add(1))?;
            }
            "git" => {
                let commands = git_command::embedded_commands(args).into_iter();
                for (code, source) in commands.filter(|(code, _)| !code.trim().is_empty()) {
                    self.walk_command(&code, source, depth.saturating_add(1))?;
                }
                for expanded_git in git_command::alias_expansions(args) {
                    self.walk_nested(&expanded_git, depth)?;
                }
            }
            _ if is_posix_shell(bin) => {
                if let Some(ShellCodeArg::Code(code)) = find_shell_c_payload(args) {
                    self.walk_nested(code, depth)?;
                }
            }
            _ => {}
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
                    return self.stop_at_limit();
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

/// Whether the word is nothing but unquoted expansions, so that no word is left if they are empty.
fn can_vanish(token: &ShellToken) -> bool {
    if !token.has_unquoted_expansion || !token.text.starts_with(['$', '`']) {
        return false;
    }

    // The scan leaves a substitution empty.
    let variables = token.text.replace("$()", "").replace("``", "");
    variables
        .split('$')
        .all(|name| name.is_empty() || name == "@" || name == "*" || is_parameter_name(name))
}

fn is_parameter_name(name: &str) -> bool {
    is_variable_name(name) || name.chars().all(|ch| ch.is_ascii_digit())
}

fn without_vanishing(tokens: &[ShellToken]) -> Vec<ShellToken> {
    tokens
        .iter()
        .filter(|token| !can_vanish(token))
        .cloned()
        .collect()
}

/// Index behind the options of the keyword `time` at `idx`, if it has any.
fn skip_time_options(words: &[String], idx: usize) -> Option<usize> {
    let first = idx.saturating_add(1);
    let options = words.get(first..)?;
    let posix_count = options.iter().take_while(|word| *word == "-p").count();
    let has_dashes = options.get(posix_count).is_some_and(|word| word == "--");
    let count = posix_count.saturating_add(usize::from(has_dashes));
    (count > 0).then(|| first.saturating_add(count))
}

/// The command line that a launcher hands to a shell, where `words` are what follows its options.
fn launcher_code(bin: &str, words: &[String]) -> Option<String> {
    match (bin, words) {
        ("flock", [flag, code, ..]) if flag == "-c" || flag == "--command" => Some(code.clone()),
        ("ssh" | "watch" | "parallel", _) => {
            let words = words.strip_prefix(&[":::".to_owned()]).unwrap_or(words);
            (!words.is_empty()).then(|| words.join(" "))
        }
        _ => None,
    }
}

/// Whether the shell runs the input that `owner` opens, or can run it. `None` if it is data.
fn input_source(
    scan: &ShellScan,
    roles: &StdinRoles,
    owner: Option<StagePosition>,
) -> Option<PayloadSource> {
    if roles.feeds_shell(owner) {
        return Some(PayloadSource::Commands);
    }
    scan.has_unclear_end.then_some(PayloadSource::Input)
}

fn classify_stage_stdin(
    stage: &PipelineStage,
    tokenized: &TokenizedStage,
    system: HostSystem,
) -> StageStdinRole {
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
    let joins_pipelines = tokenized.ends_with_paren
        || tokenized.tokens.iter().any(|tok| {
            tok.paren == ParenOperator::Group
                || is_grouping_or_shell_prefix_keyword(&tok.text)
                || begins_compound_command(&tok.text)
                || matches!(tok.text.as_str(), "exec" | "function")
        });
    let is_closing = |tok: &ShellToken| tok.paren == ParenOperator::Group && tok.text == ")";
    let mut stdin_use = StdinUse::Data;
    for part in tokenized.tokens.split(is_closing) {
        stdin_use = stdin_use.max(slice_stdin_use(part, system, 0));
        // Without its arguments, a shell reads its input.
        if part.iter().any(can_vanish) {
            stdin_use = stdin_use.max(slice_stdin_use(&without_vanishing(part), system, 0));
        }
    }
    // `tee >(bash)` hands its input on. The scan leaves the substitution empty.
    if stage.text.contains(">()") {
        stdin_use = stdin_use.max(StdinUse::Unknown);
    }
    StageStdinRole {
        stdin_use,
        starts_group,
        is_compound_closer,
        joins_pipelines,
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
    if !su_commands(args).is_empty() {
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

/// Whether `xargs` or `parallel` with these arguments runs the program that its input names.
fn runs_words_of_input(bin: &str, command: Option<&[String]>) -> bool {
    match command.and_then(<[String]>::first) {
        // Without a command, `parallel` runs each line and `xargs` prints it.
        None => bin == "parallel",
        Some(program) => program.starts_with('{'),
    }
}

/// What a program does with its input, if that does not depend on another program that it starts.
/// `is_argument_input` tells whether `xargs` or `parallel` makes arguments of the input.
fn program_stdin_use(bin: &str, args: &[String], is_argument_input: bool) -> Option<StdinUse> {
    let runs_stdin = match bin {
        "eval" => return Some(StdinUse::Unknown),
        "command" if is_command_builtin_query(args) => false,
        "." | "source" => sources_stdin(args),
        // Without a command, it starts a shell.
        "script" => script_commands(args).is_empty(),
        // The input can be code for `sh -c`, as in `xargs -I{} sh -c '{}'`.
        _ if is_posix_shell(bin) => is_argument_input || shell_reads_program_from_stdin(args),
        _ => return None,
    };
    Some(if runs_stdin {
        StdinUse::Commands
    } else {
        StdinUse::Data
    })
}

/// Offset in `args` of the program that `su` or `runuser` starts without a shell, or else what the
/// shell does with its input.
fn su_program_offset(bin: &str, args: &[String]) -> Result<usize, StdinUse> {
    match classify_su_or_runuser(bin, args) {
        SuStdinDisposition::ShellArgs(shell_args) if shell_reads_program_from_stdin(shell_args) => {
            Err(StdinUse::Commands)
        }
        SuStdinDisposition::InlineCommand | SuStdinDisposition::ShellArgs(_) => Err(StdinUse::Data),
        SuStdinDisposition::DirectCommand(offset) if offset < args.len() => Ok(offset),
        SuStdinDisposition::DirectCommand(_) => Err(StdinUse::Commands),
    }
}

fn slice_stdin_use(
    tokens: &[ShellToken],
    system: HostSystem,
    mut launcher_steps: usize,
) -> StdinUse {
    let words: Vec<String> = tokens.iter().map(|token| token.text.clone()).collect();
    let mut idx = 0usize;
    let mut is_argument_input = false;
    loop {
        idx = skip_non_launcher_prefixes(&words, idx);
        let Some((word, args)) = words.get(idx..).and_then(<[String]>::split_first) else {
            return StdinUse::Data;
        };
        // Dynamic command heads (`$SHELL`, `$(which sh)`, `/bin/?h`) may invoke any shell; fail
        // closed so attached here-documents and here-strings are always inspected (`CS-34`).
        if launcher_steps > MAX_LAUNCHER_STEPS
            || tokens.get(idx).is_some_and(is_dynamic_command_head)
        {
            return StdinUse::Unknown;
        }

        let bin = system.program_name(word);
        if let Some(stdin_use) = program_stdin_use(&bin, args, is_argument_input) {
            return stdin_use;
        }

        launcher_steps = launcher_steps.saturating_add(1);
        if let Some(code) = env_split_string(args).filter(|_| bin.as_ref() == "env") {
            let split_stage = PipelineStage {
                text: code,
                hidden_parameters: Vec::new(),
            };
            let split_tokens = tokenize_stage(&split_stage).tokens;
            return slice_stdin_use(&split_tokens, system, launcher_steps);
        }

        let next_idx = if matches!(bin.as_ref(), "su" | "runuser") {
            match su_program_offset(&bin, args) {
                Ok(offset) => Some(idx.saturating_add(1).saturating_add(offset)),
                Err(stdin_use) => return stdin_use,
            }
        } else {
            skip_launcher_prefix(&bin, &words, idx)
        };
        if matches!(bin.as_ref(), "parallel" | "xargs") {
            is_argument_input = true;
            if runs_words_of_input(&bin, next_idx.and_then(|next| words.get(next..))) {
                return StdinUse::Commands;
            }
        }

        let Some(next_idx) = next_idx else {
            let starts_shell =
                matches!(bin.as_ref(), "sudo" | "doas") && sudo_or_doas_starts_shell(&bin, args);
            return if starts_shell {
                StdinUse::Commands
            } else {
                StdinUse::Data
            };
        };
        idx = next_idx;
    }
}
