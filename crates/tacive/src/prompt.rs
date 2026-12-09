//! Modern interactive CLI prompter (`InteractivePrompter` with arrow-key
//! navigation and live search when running on a TTY with `feature = "tui"`,
//! plus `LinePrompter` fallback for piped stdin, tests, and `--no-default-features`).

use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::bail;
use tacive_core::{SourceConfig, TaciveConfig};

use crate::admin_client::AdminClient;
use crate::term::TermStyle;

/// Returns `true` when running inside an interactive terminal (`stdin` and `stderr`
/// are TTYs) and interactive TUI/crossterm support is compiled in (`feature = "tui"`).
pub fn is_interactive_tty() -> bool {
    #[cfg(feature = "tui")]
    {
        use std::io::IsTerminal;
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
    }
    #[cfg(not(feature = "tui"))]
    {
        false
    }
}

/// Run a synchronous interactive closure using [`InteractivePrompter`] on TTYs
/// or [`LinePrompter`] fallback otherwise.
pub fn with_prompter<R>(
    f: impl FnOnce(&mut dyn Prompter) -> anyhow::Result<R>,
) -> anyhow::Result<R> {
    #[cfg(feature = "tui")]
    {
        if is_interactive_tty() {
            let mut prompter = InteractivePrompter::new();
            return f(&mut prompter);
        }
    }
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut stderr = std::io::stderr();
    let mut prompter = LinePrompter::new(&mut reader, &mut stderr);
    f(&mut prompter)
}

/// Pick a configured source ID from a TOML config file (filtered by `filter`).
pub fn pick_source_from_config(
    config_path: &Path,
    prompter: &mut dyn Prompter,
    filter: impl Fn(&str, &SourceConfig) -> bool,
) -> anyhow::Result<String> {
    let cfg = TaciveConfig::from_file(config_path)?;
    let mut opts = Vec::new();
    for (id, src) in &cfg.sources {
        if !filter(id, src) {
            continue;
        }
        let kind = src
            .connector
            .as_deref()
            .or(src.handler.as_deref())
            .unwrap_or("http")
            .to_owned();
        let detail = src.origin.clone().or_else(|| {
            (!src.token_keys.is_empty()).then(|| format!("{} token key(s)", src.token_keys.len()))
        });
        opts.push(SelectOption {
            value: id.clone(),
            label: src.origin.clone().unwrap_or_else(|| id.clone()),
            badge: Some(kind),
            detail,
        });
    }
    if opts.is_empty() {
        bail!(
            "no matching sources configured in {}",
            config_path.display()
        );
    }
    let idx = prompter.select("Source", &opts, true, None)?;
    Ok(opts[idx].value.clone())
}

/// Pick a source ID from a running admin API (`GET /__admin/sources`), falling
/// back to a local config file if provided and reachable on disk.
pub async fn pick_source_from_admin(
    admin: &AdminClient,
    fallback_config: Option<&Path>,
) -> anyhow::Result<String> {
    if let Ok(resp) = admin.get_json("/__admin/sources").await
        && let Some(arr) = resp.get("sources").and_then(|v| v.as_array())
    {
        let opts: Vec<SelectOption> = arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|id| SelectOption {
                value: id.to_owned(),
                label: id.to_owned(),
                badge: None,
                detail: None,
            })
            .collect();
        if !opts.is_empty() {
            return with_prompter(|p| {
                let idx = p.select("Source", &opts, true, None)?;
                Ok(opts[idx].value.clone())
            });
        }
    }

    if let Some(cfg_path) = fallback_config
        && cfg_path.is_file()
    {
        return with_prompter(|p| pick_source_from_config(cfg_path, p, |_, _| true));
    }

    bail!(
        "no sources returned by `/__admin/sources` and no local config found; pass <source> explicitly"
    )
}

/// One selectable option in [`Prompter::select`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectOption {
    pub value: String,
    pub label: String,
    pub badge: Option<String>,
    pub detail: Option<String>,
}

/// Pure, testable filter + cursor navigation state for inline selection lists.
#[cfg(any(feature = "tui", test))]
#[derive(Debug, Clone)]
pub struct SelectState {
    options: Vec<SelectOption>,
    filtered: Vec<usize>,
    cursor: usize,
    query: String,
    searchable: bool,
}

#[cfg(any(feature = "tui", test))]
impl SelectState {
    pub fn new(options: Vec<SelectOption>, searchable: bool, initial_value: Option<&str>) -> Self {
        let filtered: Vec<usize> = (0..options.len()).collect();
        let initial_cursor = initial_value
            .and_then(|val| options.iter().position(|o| o.value == val))
            .unwrap_or(0);
        Self {
            options,
            filtered,
            cursor: initial_cursor,
            query: String::new(),
            searchable,
        }
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    pub fn searchable(&self) -> bool {
        self.searchable
    }

    pub fn total_len(&self) -> usize {
        self.options.len()
    }

    pub fn filtered_len(&self) -> usize {
        self.filtered.len()
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn options(&self) -> &[SelectOption] {
        &self.options
    }

    pub fn selected_original_index(&self) -> Option<usize> {
        self.filtered.get(self.cursor).copied()
    }

    pub fn selected(&self) -> Option<&SelectOption> {
        self.selected_original_index()
            .and_then(|idx| self.options.get(idx))
    }

    pub fn move_up(&mut self) {
        if self.filtered.is_empty() {
            self.cursor = 0;
            return;
        }
        if self.cursor == 0 {
            self.cursor = self.filtered.len() - 1;
        } else {
            self.cursor -= 1;
        }
    }

    pub fn move_down(&mut self) {
        if self.filtered.is_empty() {
            self.cursor = 0;
            return;
        }
        self.cursor = (self.cursor + 1) % self.filtered.len();
    }

    pub fn page_up(&mut self, page: usize) {
        if self.filtered.is_empty() {
            return;
        }
        self.cursor = self.cursor.saturating_sub(page.max(1));
    }

    pub fn page_down(&mut self, page: usize) {
        if self.filtered.is_empty() {
            return;
        }
        let max_idx = self.filtered.len() - 1;
        self.cursor = (self.cursor + page.max(1)).min(max_idx);
    }

    pub fn move_home(&mut self) {
        self.cursor = 0;
    }

    pub fn move_end(&mut self) {
        if !self.filtered.is_empty() {
            self.cursor = self.filtered.len() - 1;
        }
    }

    pub fn push_char(&mut self, ch: char) {
        if !self.searchable {
            return;
        }
        self.query.push(ch);
        self.apply_filter();
    }

    pub fn pop_char(&mut self) {
        if !self.searchable || self.query.is_empty() {
            return;
        }
        self.query.pop();
        self.apply_filter();
    }

    pub fn clear_query(&mut self) {
        if !self.searchable || self.query.is_empty() {
            return;
        }
        self.query.clear();
        self.apply_filter();
    }

    fn apply_filter(&mut self) {
        let q = self.query.trim().to_ascii_lowercase();
        if q.is_empty() {
            self.filtered = (0..self.options.len()).collect();
            self.cursor = 0;
            return;
        }

        let mut scored: Vec<(u8, usize)> = self
            .options
            .iter()
            .enumerate()
            .filter_map(|(idx, opt)| score_option(opt, &q).map(|score| (score, idx)))
            .collect();
        scored.sort_by_key(|&(score, idx)| (score, idx));
        self.filtered = scored.into_iter().map(|(_, idx)| idx).collect();
        self.cursor = 0;
    }

    /// Return `(window_start, visible_original_indices)` keeping `cursor` in view.
    pub fn visible_window(&self, max_rows: usize) -> (usize, &[usize]) {
        if self.filtered.is_empty() || max_rows == 0 {
            return (0, &[]);
        }
        let len = self.filtered.len();
        if len <= max_rows {
            return (0, &self.filtered);
        }
        let half = max_rows / 2;
        let max_start = len - max_rows;
        let start = self.cursor.saturating_sub(half).min(max_start);
        let end = (start + max_rows).min(len);
        (start, &self.filtered[start..end])
    }
}

/// Pure, testable state for searchable multi-select checklists.
#[cfg(any(feature = "tui", test))]
#[derive(Debug, Clone)]
pub struct MultiSelectState {
    select: SelectState,
    checked: Vec<bool>,
}

#[cfg(any(feature = "tui", test))]
#[cfg_attr(not(feature = "tui"), allow(dead_code))]
impl MultiSelectState {
    pub fn new(options: Vec<SelectOption>, searchable: bool, initial_checked: &[bool]) -> Self {
        let len = options.len();
        let mut checked = vec![false; len];
        for (dst, &src) in checked.iter_mut().zip(initial_checked.iter()) {
            *dst = src;
        }
        Self {
            select: SelectState::new(options, searchable, None),
            checked,
        }
    }

    pub fn select_state(&self) -> &SelectState {
        &self.select
    }

    pub fn toggle_current(&mut self) {
        if let Some(orig) = self.select.selected_original_index()
            && let Some(flag) = self.checked.get_mut(orig)
        {
            *flag = !*flag;
        }
    }

    pub fn toggle_all_filtered(&mut self) {
        let any_unchecked = self.select.filtered.iter().any(|&idx| !self.checked[idx]);
        let target = any_unchecked;
        for &idx in &self.select.filtered {
            self.checked[idx] = target;
        }
    }

    pub fn checked_indices(&self) -> Vec<usize> {
        self.checked
            .iter()
            .enumerate()
            .filter_map(|(idx, &on)| on.then_some(idx))
            .collect()
    }

    #[cfg(test)]
    pub fn is_checked(&self, orig_idx: usize) -> bool {
        self.checked.get(orig_idx).copied().unwrap_or(false)
    }

    #[cfg(test)]
    pub fn checked_count(&self) -> usize {
        self.checked.iter().filter(|&&c| c).count()
    }

    pub fn checked_flags(&self) -> &[bool] {
        &self.checked
    }

    pub fn query(&self) -> &str {
        self.select.query()
    }

    pub fn searchable(&self) -> bool {
        self.select.searchable()
    }

    pub fn move_up(&mut self) {
        self.select.move_up();
    }

    pub fn move_down(&mut self) {
        self.select.move_down();
    }

    pub fn page_up(&mut self, page: usize) {
        self.select.page_up(page);
    }

    pub fn page_down(&mut self, page: usize) {
        self.select.page_down(page);
    }

    pub fn move_home(&mut self) {
        self.select.move_home();
    }

    pub fn move_end(&mut self) {
        self.select.move_end();
    }

    pub fn push_char(&mut self, ch: char) {
        self.select.push_char(ch);
    }

    pub fn pop_char(&mut self) {
        self.select.pop_char();
    }

    pub fn clear_query(&mut self) {
        self.select.clear_query();
    }
}

#[cfg(any(feature = "tui", test))]
fn score_option(opt: &SelectOption, q_lower: &str) -> Option<u8> {
    let val = opt.value.to_ascii_lowercase();
    let label = opt.label.to_ascii_lowercase();
    let badge = opt
        .badge
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let detail = opt
        .detail
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if val == q_lower {
        Some(0)
    } else if val.starts_with(q_lower) {
        Some(1)
    } else if val.contains(q_lower) || label.starts_with(q_lower) {
        Some(2)
    } else if label.contains(q_lower) || badge.contains(q_lower) || detail.contains(q_lower) {
        Some(3)
    } else if is_ordered_subsequence(&val, q_lower) {
        Some(4)
    } else {
        None
    }
}

#[cfg(any(feature = "tui", test))]
fn is_ordered_subsequence(haystack: &str, needle: &str) -> bool {
    let mut needle_chars = needle.chars();
    let Some(mut target) = needle_chars.next() else {
        return true;
    };
    for ch in haystack.chars() {
        if ch == target {
            match needle_chars.next() {
                Some(next) => target = next,
                None => return true,
            }
        }
    }
    false
}

/// Truncate plain text to at most `max_chars` Unicode scalar values, appending `…` if cut.
#[cfg(any(feature = "tui", test))]
pub fn truncate_plain(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    if max_chars == 1 {
        return "…".to_owned();
    }
    let mut out: String = text.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Interactive or line-oriented prompt abstraction shared across CLI wizards.
pub trait Prompter {
    fn select(
        &mut self,
        prompt: &str,
        options: &[SelectOption],
        searchable: bool,
        default_value: Option<&str>,
    ) -> anyhow::Result<usize>;

    fn multi_select(
        &mut self,
        prompt: &str,
        options: &[SelectOption],
        searchable: bool,
        initial_checked: &[bool],
    ) -> anyhow::Result<Vec<usize>>;

    fn confirm(&mut self, prompt: &str, default: bool) -> anyhow::Result<bool>;

    fn input(
        &mut self,
        prompt: &str,
        default: Option<&str>,
        required: bool,
        hint: Option<&str>,
    ) -> anyhow::Result<Option<String>>;

    fn secret(&mut self, prompt: &str, hint: Option<&str>) -> anyhow::Result<String>;

    fn info(&mut self, line: &str) -> anyhow::Result<()>;

    fn warn(&mut self, line: &str) -> anyhow::Result<()>;
}

/// Line-oriented fallback prompter for piped stdin, unit tests, and `--no-default-features`.
pub struct LinePrompter<'a> {
    reader: &'a mut dyn BufRead,
    out: &'a mut dyn Write,
    style: TermStyle,
}

impl<'a> LinePrompter<'a> {
    pub fn new(reader: &'a mut dyn BufRead, out: &'a mut dyn Write) -> Self {
        Self {
            reader,
            out,
            style: TermStyle::for_stderr(),
        }
    }

    fn read_line_trimmed(&mut self) -> anyhow::Result<String> {
        let mut line = String::new();
        let n = self.reader.read_line(&mut line)?;
        if n == 0 {
            bail!("unexpected end of input during interactive wizard");
        }
        Ok(line.trim().to_owned())
    }
}

impl Prompter for LinePrompter<'_> {
    fn select(
        &mut self,
        prompt: &str,
        options: &[SelectOption],
        _searchable: bool,
        default_value: Option<&str>,
    ) -> anyhow::Result<usize> {
        if options.is_empty() {
            bail!("no options available for `{prompt}`");
        }
        let default_idx = default_value.and_then(|v| options.iter().position(|o| o.value == v));

        writeln!(self.out, "\n{}:", self.style.bold(prompt))?;
        for (idx, opt) in options.iter().enumerate() {
            let badge = opt
                .badge
                .as_deref()
                .map(|b| format!(" ({b})"))
                .unwrap_or_default();
            writeln!(
                self.out,
                "  {}) {:<16} {}{}",
                idx + 1,
                opt.value,
                opt.label,
                self.style.dim(&badge)
            )?;
        }

        loop {
            match default_idx {
                Some(idx) => write!(self.out, "Selection [{}]: ", options[idx].value)?,
                None => write!(self.out, "Selection (slug or 1-{}): ", options.len())?,
            }
            self.out.flush()?;
            let raw = self.read_line_trimmed()?;
            if raw.is_empty()
                && let Some(idx) = default_idx
            {
                return Ok(idx);
            }
            if let Some(pos) = options
                .iter()
                .position(|o| o.value.eq_ignore_ascii_case(&raw))
            {
                return Ok(pos);
            }
            if let Ok(n) = raw.parse::<usize>()
                && (1..=options.len()).contains(&n)
            {
                return Ok(n - 1);
            }
            writeln!(
                self.out,
                "  Enter a slug (e.g. `{}`) or number between 1 and {}.",
                options[0].value,
                options.len()
            )?;
        }
    }

    fn multi_select(
        &mut self,
        prompt: &str,
        options: &[SelectOption],
        _searchable: bool,
        initial_checked: &[bool],
    ) -> anyhow::Result<Vec<usize>> {
        if options.is_empty() {
            return Ok(Vec::new());
        }
        writeln!(self.out, "\n{}:", self.style.bold(prompt))?;
        for (idx, opt) in options.iter().enumerate() {
            let checked = initial_checked.get(idx).copied().unwrap_or(false);
            let mark = if checked { "x" } else { " " };
            let badge = opt
                .badge
                .as_deref()
                .map(|b| format!(" ({b})"))
                .unwrap_or_default();
            writeln!(
                self.out,
                "  [{mark}] {}) {:<16} {}{}",
                idx + 1,
                opt.value,
                opt.label,
                self.style.dim(&badge)
            )?;
        }
        write!(
            self.out,
            "Select comma-separated slugs/numbers, `all`, or Enter to keep defaults: "
        )?;
        self.out.flush()?;
        let raw = self.read_line_trimmed()?;
        if raw.is_empty() {
            return Ok(initial_checked
                .iter()
                .enumerate()
                .filter_map(|(i, &c)| (i < options.len() && c).then_some(i))
                .collect());
        }
        if raw.eq_ignore_ascii_case("all") {
            return Ok((0..options.len()).collect());
        }
        if raw.eq_ignore_ascii_case("none") {
            return Ok(Vec::new());
        }
        let mut chosen = Vec::new();
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let resolved = options
                .iter()
                .position(|o| o.value.eq_ignore_ascii_case(part))
                .or_else(|| {
                    part.parse::<usize>()
                        .ok()
                        .filter(|n| (1..=options.len()).contains(n))
                        .map(|n| n - 1)
                });
            if let Some(idx) = resolved
                && !chosen.contains(&idx)
            {
                chosen.push(idx);
            }
        }
        Ok(chosen)
    }

    fn confirm(&mut self, prompt: &str, default: bool) -> anyhow::Result<bool> {
        let def_label = if default { "Y/n" } else { "y/N" };
        loop {
            write!(self.out, "  {prompt} [{def_label}]: ")?;
            self.out.flush()?;
            let raw = self.read_line_trimmed()?;
            if raw.is_empty() {
                return Ok(default);
            }
            match raw.to_ascii_lowercase().as_str() {
                "y" | "yes" | "true" | "1" => return Ok(true),
                "n" | "no" | "false" | "0" => return Ok(false),
                _ => writeln!(self.out, "  Expected yes or no.")?,
            }
        }
    }

    fn input(
        &mut self,
        prompt: &str,
        default: Option<&str>,
        required: bool,
        hint: Option<&str>,
    ) -> anyhow::Result<Option<String>> {
        loop {
            if let Some(def) = default {
                write!(self.out, "  {prompt} [{def}]: ")?;
            } else if required {
                write!(self.out, "  {prompt}*: ")?;
            } else {
                write!(self.out, "  {prompt} [optional]: ")?;
            }
            self.out.flush()?;
            let raw = self.read_line_trimmed()?;
            if !raw.is_empty() {
                return Ok(Some(raw));
            }
            if let Some(def) = default {
                return Ok(Some(def.to_owned()));
            }
            if !required {
                return Ok(None);
            }
            let extra = hint.map(|h| format!(" — {h}")).unwrap_or_default();
            writeln!(self.out, "  `{prompt}` is required.{extra}")?;
        }
    }

    fn secret(&mut self, prompt: &str, hint: Option<&str>) -> anyhow::Result<String> {
        self.input(prompt, None, true, hint)?
            .ok_or_else(|| anyhow::anyhow!("missing required `{prompt}`"))
    }

    fn info(&mut self, line: &str) -> anyhow::Result<()> {
        writeln!(self.out, "{line}")?;
        Ok(())
    }

    fn warn(&mut self, line: &str) -> anyhow::Result<()> {
        writeln!(self.out, "  {line}")?;
        Ok(())
    }
}

/// Interactive `crossterm` inline TTY prompter with arrow keys and live search.
#[cfg(feature = "tui")]
pub struct InteractivePrompter {
    style: TermStyle,
}

#[cfg(feature = "tui")]
impl InteractivePrompter {
    pub fn new() -> Self {
        Self {
            style: TermStyle::for_stderr(),
        }
    }
}

#[cfg(feature = "tui")]
struct RawModeGuard;

#[cfg(feature = "tui")]
impl RawModeGuard {
    fn enter() -> anyhow::Result<Self> {
        crossterm::terminal::enable_raw_mode()?;
        let mut stderr = std::io::stderr();
        crossterm::queue!(stderr, crossterm::cursor::Hide)?;
        stderr.flush()?;
        Ok(Self)
    }
}

#[cfg(feature = "tui")]
impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let mut stderr = std::io::stderr();
        let _ = crossterm::execute!(stderr, crossterm::cursor::Show);
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

#[cfg(feature = "tui")]
fn erase_rendered_block(stderr: &mut std::io::Stderr, lines: u16) -> anyhow::Result<()> {
    use crossterm::cursor::{MoveToColumn, MoveUp};
    use crossterm::terminal::{Clear, ClearType};

    if lines > 0 {
        crossterm::queue!(
            stderr,
            MoveToColumn(0),
            MoveUp(lines),
            Clear(ClearType::FromCursorDown)
        )?;
    } else {
        crossterm::queue!(stderr, MoveToColumn(0), Clear(ClearType::CurrentLine))?;
    }
    stderr.flush()?;
    Ok(())
}

#[cfg(feature = "tui")]
fn render_list_frame(
    stderr: &mut std::io::Stderr,
    style: TermStyle,
    prompt: &str,
    state: &SelectState,
    checked_flags: Option<&[bool]>,
    prev_lines: u16,
) -> anyhow::Result<u16> {
    use crossterm::cursor::{MoveToColumn, MoveUp};
    use crossterm::terminal::{Clear, ClearType};

    const MAX_VISIBLE_ROWS: usize = 8;

    let (term_w, term_h) = crossterm::terminal::size().unwrap_or((80, 24));
    let max_cols = usize::from(term_w.max(30)).saturating_sub(2);
    let visible_cap = usize::from(term_h.saturating_sub(6)).clamp(3, MAX_VISIBLE_ROWS);

    if prev_lines > 0 {
        crossterm::queue!(
            stderr,
            MoveToColumn(0),
            MoveUp(prev_lines),
            Clear(ClearType::FromCursorDown)
        )?;
    }

    let mut lines_written: u16 = 0;

    // Header row
    let header_plain = if state.searchable() {
        let count_tag = match checked_flags {
            Some(flags) => format!(
                "({} selected · {} of {})",
                flags.iter().filter(|&&c| c).count(),
                state.filtered_len(),
                state.total_len()
            ),
            None => format!("({} of {})", state.filtered_len(), state.total_len()),
        };
        let search_part = if state.query().is_empty() {
            style.dim("type to filter…")
        } else {
            format!("{}▏", style.bold_cyan(state.query()))
        };
        let prefix = format!(
            "  {} {}  {} ",
            style.cyan("?"),
            style.bold(prompt),
            style.cyan("›")
        );
        format!("{prefix}{search_part}  {}", style.dim(&count_tag))
    } else {
        let fit = truncate_plain(prompt, max_cols.saturating_sub(4));
        format!("  {} {}", style.cyan("?"), style.bold(&fit))
    };
    write!(stderr, "{header_plain}\r\n")?;
    lines_written += 1;

    let (win_start, visible) = state.visible_window(visible_cap);
    if win_start > 0 {
        let msg = truncate_plain(&format!("  ▲ {win_start} more"), max_cols);
        write!(stderr, "{}\r\n", style.dim(&msg))?;
        lines_written += 1;
    }

    if visible.is_empty() {
        write!(stderr, "{}\r\n", style.dim("    (no matching options)"))?;
        lines_written += 1;
    } else {
        for (offset, &orig_idx) in visible.iter().enumerate() {
            let opt = &state.options()[orig_idx];
            let is_active = win_start + offset == state.cursor();
            let badge_plain = opt
                .badge
                .as_deref()
                .map(|b| format!("[{b}]"))
                .unwrap_or_default();

            let check_col = match checked_flags {
                Some(flags) => {
                    if flags.get(orig_idx).copied().unwrap_or(false) {
                        format!("{} ", style.bold_green("◉"))
                    } else {
                        format!("{} ", style.dim("◯"))
                    }
                }
                None => String::new(),
            };
            let check_reserve = if checked_flags.is_some() { 2 } else { 0 };

            let label_budget = max_cols
                .saturating_sub(4 + check_reserve)
                .saturating_sub(18)
                .saturating_sub(badge_plain.chars().count() + 2);
            let label_fit = truncate_plain(&opt.label, label_budget.max(8));
            let val_fit = truncate_plain(&opt.value, 16);

            if is_active {
                let badge_styled = if badge_plain.is_empty() {
                    String::new()
                } else {
                    format!(" {}", style.cyan(&badge_plain))
                };
                write!(
                    stderr,
                    "  {} {check_col}{} {}{}\r\n",
                    style.bold_cyan("▸"),
                    style.bold_cyan(&format!("{val_fit:<16}")),
                    style.bold(&label_fit),
                    badge_styled
                )?;
            } else {
                let badge_styled = if badge_plain.is_empty() {
                    String::new()
                } else {
                    format!(" {}", style.dim(&badge_plain))
                };
                write!(
                    stderr,
                    "    {check_col}{val_fit:<16} {}{}\r\n",
                    style.dim(&label_fit),
                    badge_styled
                )?;
            }
            lines_written += 1;
        }
    }

    let below = state
        .filtered_len()
        .saturating_sub(win_start + visible.len());
    if below > 0 {
        let msg = truncate_plain(&format!("  ▼ {below} more"), max_cols);
        write!(stderr, "{}\r\n", style.dim(&msg))?;
        lines_written += 1;
    }

    if let Some(active) = state.selected()
        && let Some(detail) = &active.detail
    {
        let fit = truncate_plain(detail, max_cols.saturating_sub(4));
        write!(stderr, "    {}\r\n", style.dim(&fit))?;
        lines_written += 1;
    }

    let hint = match (checked_flags.is_some(), state.searchable()) {
        (true, true) => {
            "  ↑/↓ move · space toggle · ctrl+a all · type to search · enter confirm · esc cancel"
        }
        (true, false) => "  ↑/↓ move · space toggle · a all · enter confirm · esc cancel",
        (false, true) => "  ↑/↓ move · type to search · enter select · esc cancel",
        (false, false) => "  ↑/↓ move · enter select · esc cancel",
    };
    let hint_fit = truncate_plain(hint, max_cols);
    write!(stderr, "{}\r\n", style.dim(&hint_fit))?;
    lines_written += 1;

    stderr.flush()?;
    Ok(lines_written)
}

#[cfg(feature = "tui")]
impl Prompter for InteractivePrompter {
    fn select(
        &mut self,
        prompt: &str,
        options: &[SelectOption],
        searchable: bool,
        default_value: Option<&str>,
    ) -> anyhow::Result<usize> {
        use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};

        if options.is_empty() {
            bail!("no options available for `{prompt}`");
        }

        let mut state = SelectState::new(options.to_vec(), searchable, default_value);
        let guard = RawModeGuard::enter()?;
        let mut stderr = std::io::stderr();
        let mut prev_lines = render_list_frame(&mut stderr, self.style, prompt, &state, None, 0)?;

        loop {
            match event::read()? {
                Event::Resize(_, _) => {
                    prev_lines = render_list_frame(
                        &mut stderr,
                        self.style,
                        prompt,
                        &state,
                        None,
                        prev_lines,
                    )?;
                }
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                    let alt = key.modifiers.contains(KeyModifiers::ALT);
                    match key.code {
                        KeyCode::Char('c') if ctrl => {
                            let _ = erase_rendered_block(&mut stderr, prev_lines);
                            drop(guard);
                            writeln!(stderr, "  {} Cancelled", self.style.err())?;
                            bail!("cancelled");
                        }
                        KeyCode::Esc => {
                            if state.searchable() && !state.query().is_empty() {
                                state.clear_query();
                            } else {
                                let _ = erase_rendered_block(&mut stderr, prev_lines);
                                drop(guard);
                                writeln!(stderr, "  {} Cancelled", self.style.err())?;
                                bail!("cancelled");
                            }
                        }
                        KeyCode::Enter => {
                            if let Some(orig_idx) = state.selected_original_index() {
                                let chosen = &options[orig_idx];
                                let _ = erase_rendered_block(&mut stderr, prev_lines);
                                drop(guard);
                                let summary = if chosen.value == chosen.label {
                                    chosen.label.clone()
                                } else {
                                    format!("{} ({})", chosen.value, chosen.label)
                                };
                                writeln!(
                                    stderr,
                                    "  {} {}  {}",
                                    self.style.ok(),
                                    self.style.bold(prompt),
                                    self.style.cyan(&summary)
                                )?;
                                return Ok(orig_idx);
                            }
                        }
                        KeyCode::Up => state.move_up(),
                        KeyCode::Down => state.move_down(),
                        KeyCode::Char('p') if ctrl => state.move_up(),
                        KeyCode::Char('n') if ctrl => state.move_down(),
                        KeyCode::Char('k') if !ctrl && !alt && !state.searchable() => {
                            state.move_up()
                        }
                        KeyCode::Char('j') if !ctrl && !alt && !state.searchable() => {
                            state.move_down()
                        }
                        KeyCode::PageUp => state.page_up(8),
                        KeyCode::PageDown => state.page_down(8),
                        KeyCode::Home => state.move_home(),
                        KeyCode::End => state.move_end(),
                        KeyCode::Backspace if state.searchable() => state.pop_char(),
                        KeyCode::Char('u') if ctrl && state.searchable() => state.clear_query(),
                        KeyCode::Char(c)
                            if state.searchable() && !ctrl && !alt && !c.is_control() =>
                        {
                            state.push_char(c);
                        }
                        _ => {}
                    }
                    prev_lines = render_list_frame(
                        &mut stderr,
                        self.style,
                        prompt,
                        &state,
                        None,
                        prev_lines,
                    )?;
                }
                _ => {}
            }
        }
    }

    fn multi_select(
        &mut self,
        prompt: &str,
        options: &[SelectOption],
        searchable: bool,
        initial_checked: &[bool],
    ) -> anyhow::Result<Vec<usize>> {
        use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};

        if options.is_empty() {
            return Ok(Vec::new());
        }

        let mut state = MultiSelectState::new(options.to_vec(), searchable, initial_checked);
        let guard = RawModeGuard::enter()?;
        let mut stderr = std::io::stderr();
        let mut prev_lines = render_list_frame(
            &mut stderr,
            self.style,
            prompt,
            state.select_state(),
            Some(state.checked_flags()),
            0,
        )?;

        loop {
            match event::read()? {
                Event::Resize(_, _) => {
                    prev_lines = render_list_frame(
                        &mut stderr,
                        self.style,
                        prompt,
                        state.select_state(),
                        Some(state.checked_flags()),
                        prev_lines,
                    )?;
                }
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                    let alt = key.modifiers.contains(KeyModifiers::ALT);
                    match key.code {
                        KeyCode::Char('c') if ctrl => {
                            let _ = erase_rendered_block(&mut stderr, prev_lines);
                            drop(guard);
                            writeln!(stderr, "  {} Cancelled", self.style.err())?;
                            bail!("cancelled");
                        }
                        KeyCode::Esc => {
                            if state.searchable() && !state.query().is_empty() {
                                state.clear_query();
                            } else {
                                let _ = erase_rendered_block(&mut stderr, prev_lines);
                                drop(guard);
                                writeln!(stderr, "  {} Cancelled", self.style.err())?;
                                bail!("cancelled");
                            }
                        }
                        KeyCode::Enter => {
                            let chosen = state.checked_indices();
                            let count = chosen.len();
                            let _ = erase_rendered_block(&mut stderr, prev_lines);
                            drop(guard);
                            writeln!(
                                stderr,
                                "  {} {}  {}",
                                self.style.ok(),
                                self.style.bold(prompt),
                                self.style.cyan(&format!("{count} selected"))
                            )?;
                            return Ok(chosen);
                        }
                        KeyCode::Char(' ') if !ctrl && !alt => state.toggle_current(),
                        KeyCode::Char('a') if ctrl => state.toggle_all_filtered(),
                        KeyCode::Char('a') if !ctrl && !alt && !state.searchable() => {
                            state.toggle_all_filtered()
                        }
                        KeyCode::Up => state.move_up(),
                        KeyCode::Down => state.move_down(),
                        KeyCode::Char('p') if ctrl => state.move_up(),
                        KeyCode::Char('n') if ctrl => state.move_down(),
                        KeyCode::Char('k') if !ctrl && !alt && !state.searchable() => {
                            state.move_up()
                        }
                        KeyCode::Char('j') if !ctrl && !alt && !state.searchable() => {
                            state.move_down()
                        }
                        KeyCode::PageUp => state.page_up(8),
                        KeyCode::PageDown => state.page_down(8),
                        KeyCode::Home => state.move_home(),
                        KeyCode::End => state.move_end(),
                        KeyCode::Backspace if state.searchable() => state.pop_char(),
                        KeyCode::Char('u') if ctrl && state.searchable() => state.clear_query(),
                        KeyCode::Char(c)
                            if state.searchable() && !ctrl && !alt && !c.is_control() =>
                        {
                            state.push_char(c);
                        }
                        _ => {}
                    }
                    prev_lines = render_list_frame(
                        &mut stderr,
                        self.style,
                        prompt,
                        state.select_state(),
                        Some(state.checked_flags()),
                        prev_lines,
                    )?;
                }
                _ => {}
            }
        }
    }

    fn confirm(&mut self, prompt: &str, default: bool) -> anyhow::Result<bool> {
        let opts = [
            SelectOption {
                value: "yes".to_owned(),
                label: "Yes".to_owned(),
                badge: None,
                detail: None,
            },
            SelectOption {
                value: "no".to_owned(),
                label: "No".to_owned(),
                badge: None,
                detail: None,
            },
        ];
        let def = if default { "yes" } else { "no" };
        let idx = self.select(prompt, &opts, false, Some(def))?;
        Ok(idx == 0)
    }

    fn input(
        &mut self,
        prompt: &str,
        default: Option<&str>,
        required: bool,
        hint: Option<&str>,
    ) -> anyhow::Result<Option<String>> {
        let mut stderr = std::io::stderr();
        let stdin = std::io::stdin();
        loop {
            let suffix = if let Some(def) = default {
                format!(" {}", self.style.dim(&format!("[{def}]")))
            } else if required {
                self.style.cyan("*")
            } else {
                format!(" {}", self.style.dim("(optional)"))
            };
            write!(
                stderr,
                "  {} {}{}: ",
                self.style.cyan("?"),
                self.style.bold(prompt),
                suffix
            )?;
            stderr.flush()?;

            let mut line = String::new();
            let n = stdin.lock().read_line(&mut line)?;
            if n == 0 {
                bail!("unexpected end of input during interactive wizard");
            }
            let raw = line.trim();
            if !raw.is_empty() {
                let _ = erase_rendered_block(&mut stderr, 1);
                writeln!(
                    stderr,
                    "  {} {}  {}",
                    self.style.ok(),
                    self.style.bold(prompt),
                    self.style.cyan(raw)
                )?;
                return Ok(Some(raw.to_owned()));
            }
            if let Some(def) = default {
                let _ = erase_rendered_block(&mut stderr, 1);
                writeln!(
                    stderr,
                    "  {} {}  {}",
                    self.style.ok(),
                    self.style.bold(prompt),
                    self.style.cyan(def)
                )?;
                return Ok(Some(def.to_owned()));
            }
            if !required {
                let _ = erase_rendered_block(&mut stderr, 1);
                writeln!(
                    stderr,
                    "  {} {}  {}",
                    self.style.ok(),
                    self.style.bold(prompt),
                    self.style.dim("(skipped)")
                )?;
                return Ok(None);
            }
            let extra = hint.map(|h| format!(" — {h}")).unwrap_or_default();
            writeln!(
                stderr,
                "  {} `{prompt}` is required.{extra}",
                self.style.err()
            )?;
        }
    }

    fn secret(&mut self, prompt: &str, hint: Option<&str>) -> anyhow::Result<String> {
        use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};

        let mut stderr = std::io::stderr();
        loop {
            let guard = RawModeGuard::enter()?;
            let mut buf = String::new();

            let draw_secret = |stderr: &mut std::io::Stderr,
                               mask_len: usize,
                               redraw: bool|
             -> anyhow::Result<()> {
                use crossterm::cursor::MoveToColumn;
                use crossterm::terminal::{Clear, ClearType};
                if redraw {
                    crossterm::queue!(stderr, MoveToColumn(0), Clear(ClearType::CurrentLine))?;
                }
                let dots = "•".repeat(mask_len);
                write!(
                    stderr,
                    "  {} {}{}: {}",
                    self.style.cyan("?"),
                    self.style.bold(prompt),
                    self.style.cyan("*"),
                    self.style.cyan(&dots)
                )?;
                stderr.flush()?;
                Ok(())
            };

            draw_secret(&mut stderr, 0, false)?;

            let result: anyhow::Result<Option<String>> = loop {
                match event::read()? {
                    Event::Key(key) if key.kind == KeyEventKind::Press => {
                        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                        let alt = key.modifiers.contains(KeyModifiers::ALT);
                        match key.code {
                            KeyCode::Char('c') if ctrl => {
                                let _ = erase_rendered_block(&mut stderr, 0);
                                break Err(anyhow::anyhow!("cancelled"));
                            }
                            KeyCode::Esc => {
                                let _ = erase_rendered_block(&mut stderr, 0);
                                break Err(anyhow::anyhow!("cancelled"));
                            }
                            KeyCode::Enter => {
                                let _ = erase_rendered_block(&mut stderr, 0);
                                break Ok((!buf.trim().is_empty()).then(|| buf.trim().to_owned()));
                            }
                            KeyCode::Backspace => {
                                buf.pop();
                                draw_secret(&mut stderr, buf.chars().count(), true)?;
                            }
                            KeyCode::Char('u') if ctrl => {
                                buf.clear();
                                draw_secret(&mut stderr, 0, true)?;
                            }
                            KeyCode::Char(c) if !ctrl && !alt && !c.is_control() => {
                                buf.push(c);
                                draw_secret(&mut stderr, buf.chars().count(), true)?;
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            };

            drop(guard);
            match result {
                Ok(Some(val)) => {
                    writeln!(
                        stderr,
                        "  {} {}  {}",
                        self.style.ok(),
                        self.style.bold(prompt),
                        self.style.cyan("••••••••")
                    )?;
                    return Ok(val);
                }
                Ok(None) => {
                    let extra = hint.map(|h| format!(" — {h}")).unwrap_or_default();
                    writeln!(
                        stderr,
                        "  {} `{prompt}` is required.{extra}",
                        self.style.err()
                    )?;
                }
                Err(err) => {
                    writeln!(stderr, "  {} Cancelled", self.style.err())?;
                    return Err(err);
                }
            }
        }
    }

    fn info(&mut self, line: &str) -> anyhow::Result<()> {
        let mut stderr = std::io::stderr();
        writeln!(stderr, "{line}")?;
        Ok(())
    }

    fn warn(&mut self, line: &str) -> anyhow::Result<()> {
        let mut stderr = std::io::stderr();
        writeln!(stderr, "  {} {line}", self.style.yellow("!"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_options() -> Vec<SelectOption> {
        vec![
            SelectOption {
                value: "http".to_owned(),
                label: "Plain HTTP API".to_owned(),
                badge: Some("http".to_owned()),
                detail: Some("Custom upstream origin".to_owned()),
            },
            SelectOption {
                value: "anthropic".to_owned(),
                label: "Anthropic Claude API".to_owned(),
                badge: Some("http".to_owned()),
                detail: Some("Anthropic Messages API".to_owned()),
            },
            SelectOption {
                value: "github".to_owned(),
                label: "GitHub REST API".to_owned(),
                badge: Some("http".to_owned()),
                detail: Some("GitHub REST and GraphQL APIs".to_owned()),
            },
            SelectOption {
                value: "openai".to_owned(),
                label: "OpenAI API".to_owned(),
                badge: Some("http".to_owned()),
                detail: Some("OpenAI REST API".to_owned()),
            },
            SelectOption {
                value: "postgres".to_owned(),
                label: "PostgreSQL".to_owned(),
                badge: Some("postgres".to_owned()),
                detail: Some("Direct SQL pool".to_owned()),
            },
            SelectOption {
                value: "shopify".to_owned(),
                label: "Shopify Admin API".to_owned(),
                badge: Some("http".to_owned()),
                detail: Some("Shopify store Admin REST".to_owned()),
            },
            SelectOption {
                value: "stripe".to_owned(),
                label: "Stripe API".to_owned(),
                badge: Some("http".to_owned()),
                detail: Some("Stripe REST API".to_owned()),
            },
        ]
    }

    #[test]
    fn select_state_filters_ranks_and_navigates_with_window() {
        let mut st = SelectState::new(sample_options(), true, None);
        assert!(st.searchable());
        assert_eq!(st.total_len(), 7);
        assert_eq!(st.options().len(), 7);
        assert_eq!(st.filtered_len(), 7);
        assert_eq!(st.selected().unwrap().value, "http");

        // Wrap-around Up from 0 lands on last item; Down wraps back to 0.
        st.move_up();
        assert_eq!(st.selected().unwrap().value, "stripe");
        st.move_down();
        assert_eq!(st.selected().unwrap().value, "http");

        // Jump through small window (4 rows) via page_down / page_up / move_end / move_home
        st.page_down(5);
        assert_eq!(st.selected().unwrap().value, "shopify");
        let (start, win) = st.visible_window(4);
        assert_eq!(win.len(), 4);
        assert!(st.cursor() >= start && st.cursor() < start + win.len());
        st.page_up(2);
        assert_eq!(st.selected().unwrap().value, "openai");
        st.move_end();
        assert_eq!(st.selected().unwrap().value, "stripe");

        // Type "sho" -> exact prefix match ranks shopify first; pop_char widens results.
        st.move_home();
        st.push_char('s');
        st.push_char('h');
        st.push_char('o');
        assert_eq!(st.query(), "sho");
        assert_eq!(st.filtered_len(), 1);
        assert_eq!(st.selected().unwrap().value, "shopify");
        st.pop_char();
        assert_eq!(st.query(), "sh");
        assert_eq!(st.selected().unwrap().value, "shopify");

        assert_eq!(truncate_plain("hello", 5), "hello");
        assert_eq!(truncate_plain("hello world", 5), "hell…");

        // Clear and test subsequence match "pg" -> postgres.
        st.clear_query();
        assert_eq!(st.filtered_len(), 7);
        st.push_char('p');
        st.push_char('g');
        assert_eq!(st.selected().unwrap().value, "postgres");

        // Popping chars widens results cleanly; typing "ai" matches openai/anthropic via label/value.
        st.clear_query();
        st.push_char('a');
        st.push_char('i');
        let matched: Vec<String> = (0..st.filtered_len())
            .map(|_| {
                let v = st.selected().unwrap().value.clone();
                st.move_down();
                v
            })
            .collect();
        assert!(matched.iter().any(|s| s == "openai"));
        assert!(matched.iter().any(|s| s == "anthropic"));
    }

    #[test]
    fn line_prompter_accepts_slug_index_and_defaults() {
        let opts = sample_options();
        let input = b"shopify\n5\n\ny\n";
        let mut reader = Cursor::new(&input[..]);
        let mut out = Vec::new();
        let mut p = LinePrompter::new(&mut reader, &mut out);

        // Matches by slug
        let idx1 = p.select("Source type", &opts, true, None).unwrap();
        assert_eq!(opts[idx1].value, "shopify");

        // Matches by 1-based index
        let idx2 = p.select("Source type", &opts, true, None).unwrap();
        assert_eq!(opts[idx2].value, "postgres");

        // Empty input picks default_value
        let idx3 = p
            .select("Source type", &opts, false, Some("stripe"))
            .unwrap();
        assert_eq!(opts[idx3].value, "stripe");

        // Confirm parsing
        assert!(p.confirm("Enable read-only?", false).unwrap());
    }

    #[test]
    fn multi_select_state_toggles_filters_and_preserves_original_indices() {
        let opts = sample_options();
        let initial = [true, false, false, false, true, false, false];
        let mut ms = MultiSelectState::new(opts, true, &initial);
        assert_eq!(ms.checked_count(), 2);
        assert!(ms.is_checked(0));
        assert!(ms.is_checked(4));
        assert_eq!(ms.checked_indices(), vec![0, 4]);

        // Filter to "sho" -> toggles shopify (orig index 5) only.
        ms.push_char('s');
        ms.push_char('h');
        ms.push_char('o');
        assert_eq!(ms.query(), "sho");
        ms.toggle_current();
        assert_eq!(ms.checked_indices(), vec![0, 4, 5]);

        // toggle_all_filtered while filtered ("sh") checks both shopify & stripe? "sh" -> shopify only;
        // clear and test "st" (stripe), or clear -> toggle_all_filtered checks all 7.
        ms.clear_query();
        ms.toggle_all_filtered();
        assert_eq!(ms.checked_count(), 7);
        ms.toggle_all_filtered();
        assert_eq!(ms.checked_count(), 0);
    }

    #[test]
    fn line_prompter_handles_multi_select_and_secret() {
        let opts = sample_options();
        let input = b"stripe, postgres\n\nmy_secret_seed\n";
        let mut reader = Cursor::new(&input[..]);
        let mut out = Vec::new();
        let mut p = LinePrompter::new(&mut reader, &mut out);

        let chosen = p
            .multi_select(
                "Pick sources",
                &opts,
                true,
                &[true, false, false, false, false, false, false],
            )
            .unwrap();
        assert_eq!(chosen, vec![6, 4]);

        // Empty input preserves initial_checked indices.
        let kept = p
            .multi_select(
                "Pick sources",
                &opts,
                false,
                &[true, false, true, false, false, false, false],
            )
            .unwrap();
        assert_eq!(kept, vec![0, 2]);

        let sec = p.secret("Private key", None).unwrap();
        assert_eq!(sec, "my_secret_seed");
    }
}
