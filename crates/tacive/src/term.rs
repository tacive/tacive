//! Shared terminal styling and structured layout helpers for `tacive` CLI commands.
//!
//! Automatically adapts to non-TTY pipes (`std::io::IsTerminal`), respects
//! `NO_COLOR`, and honors `CLICOLOR_FORCE` (when non-empty and not `"0"`).

use std::io::IsTerminal;

#[derive(Debug, Clone, Copy)]
pub struct TermStyle {
    color: bool,
}

impl TermStyle {
    pub fn for_stdout() -> Self {
        Self {
            color: should_color(std::io::stdout().is_terminal()),
        }
    }

    pub fn for_stderr() -> Self {
        Self {
            color: should_color(std::io::stderr().is_terminal()),
        }
    }

    #[cfg(test)]
    pub const fn plain() -> Self {
        Self { color: false }
    }

    #[cfg(test)]
    pub fn color_enabled(&self) -> bool {
        self.color
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if !self.color || text.is_empty() {
            text.to_owned()
        } else {
            format!("\x1b[{code}m{text}\x1b[0m")
        }
    }

    pub fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }

    pub fn cyan(&self, text: &str) -> String {
        self.paint("36", text)
    }

    #[cfg(any(feature = "tui", test))]
    pub fn bold_cyan(&self, text: &str) -> String {
        self.paint("1;36", text)
    }

    pub fn green(&self, text: &str) -> String {
        self.paint("32", text)
    }

    pub fn bold_green(&self, text: &str) -> String {
        self.paint("1;32", text)
    }

    pub fn yellow(&self, text: &str) -> String {
        self.paint("33", text)
    }

    pub fn bold_red(&self, text: &str) -> String {
        self.paint("1;31", text)
    }

    pub fn underline_cyan(&self, text: &str) -> String {
        self.paint("4;36", text)
    }

    pub fn header(&self, title: &str, badge: &str) -> String {
        if badge.is_empty() {
            format!("  {} {}", self.cyan("◆"), self.bold(title))
        } else {
            format!("  {} {}  {}", self.cyan("◆"), self.bold(title), badge)
        }
    }

    pub fn kv(&self, label: &str, value: &str) -> String {
        format!("  {} {value}", self.dim(&format!("{label:<11}")))
    }

    pub fn status_on(&self, label: &str) -> String {
        format!("{} {}", self.bold_green("●"), self.green(label))
    }

    pub fn status_off(&self, label: &str) -> String {
        format!("{} {}", self.dim("○"), self.dim(label))
    }

    pub fn ok(&self) -> String {
        self.bold_green("✓")
    }

    pub fn err(&self) -> String {
        self.bold_red("✕")
    }

    pub fn arrow(&self) -> String {
        self.cyan("▸")
    }

    pub fn rule(&self, width: usize) -> String {
        self.dim(&"─".repeat(width))
    }
}

fn should_color(is_tty: bool) -> bool {
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if let Ok(force) = std::env::var("CLICOLOR_FORCE")
        && !force.is_empty()
        && force != "0"
    {
        return true;
    }
    is_tty
}

/// Format an `anyhow::Error` and its causal chain cleanly to stderr.
pub fn print_error(err: &anyhow::Error) {
    let s = TermStyle::for_stderr();
    let mut chain = err.chain();
    if let Some(top) = chain.next() {
        eprintln!("\n  {} {} {top}", s.err(), s.bold_red("error:"));
        for cause in chain {
            eprintln!("    {} {}", s.dim("↳"), s.dim(&cause.to_string()));
        }
        eprintln!();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_mode_emits_no_ansi_escapes_and_styled_wraps_cleanly() {
        let plain = TermStyle::plain();
        assert!(!plain.color_enabled());
        assert_eq!(plain.header("tacive", "ready"), "  ◆ tacive  ready");
        assert_eq!(
            plain.kv("Gateway", "http://127.0.0.1:8080"),
            "  Gateway     http://127.0.0.1:8080"
        );
        assert_eq!(plain.status_on("enabled"), "● enabled");
        assert_eq!(plain.status_off("disabled"), "○ disabled");
        assert!(!plain.underline_cyan("http://x").contains('\x1b'));

        let styled = TermStyle { color: true };
        assert!(styled.color_enabled());
        let painted = styled.bold_cyan("tacive");
        assert!(painted.starts_with("\x1b[1;36m"));
        assert!(painted.ends_with("\x1b[0m"));
    }
}
