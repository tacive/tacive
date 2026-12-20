//! `tacive completions <shell>`: zero-dependency shell completion generator for
//! bash, zsh, fish, and PowerShell derived directly from the `clap::Command` tree.

use clap::{Args, Command, ValueEnum};

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

#[derive(Args, Debug, Clone)]
pub struct CompletionsArgs {
    /// Target shell (`bash`, `zsh`, `fish`, or `powershell`).
    #[arg(value_enum)]
    pub shell: Shell,
}

pub fn run_completions(args: CompletionsArgs, root: &Command) -> anyhow::Result<()> {
    let script = generate_completions(args.shell, root);
    print!("{script}");
    Ok(())
}

pub fn generate_completions(shell: Shell, root: &Command) -> String {
    match shell {
        Shell::Bash => generate_bash(root),
        Shell::Zsh => generate_zsh(root),
        Shell::Fish => generate_fish(root),
        Shell::Powershell => generate_powershell(root),
    }
}

struct CmdNode {
    path: Vec<String>,
    about: String,
    subcommands: Vec<String>,
    flags: Vec<FlagInfo>,
}

struct FlagInfo {
    long: Option<String>,
    short: Option<char>,
    about: String,
    takes_value: bool,
    possible_values: Vec<String>,
}

fn collect_nodes(cmd: &Command, path: &[String], out: &mut Vec<CmdNode>) {
    let mut subcommands = Vec::new();
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() || sub.get_name() == "help" {
            continue;
        }
        subcommands.push(sub.get_name().to_owned());
    }

    let mut flags = Vec::new();
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() || arg.is_positional() {
            continue;
        }
        let long = arg.get_long().map(str::to_owned);
        let short = arg.get_short();
        if long.is_none() && short.is_none() {
            continue;
        }
        let takes_value = arg.get_num_args().is_some_and(|r| r.max_values() > 0);
        let possible_values = arg
            .get_possible_values()
            .iter()
            .filter(|v| !v.is_hide_set())
            .map(|v| v.get_name().to_owned())
            .collect();
        let about = arg
            .get_help()
            .map(|h| sanitize_desc(&h.to_string()))
            .unwrap_or_default();
        flags.push(FlagInfo {
            long,
            short,
            about,
            takes_value,
            possible_values,
        });
    }

    let about = cmd
        .get_about()
        .map(|a| sanitize_desc(&a.to_string()))
        .unwrap_or_default();

    out.push(CmdNode {
        path: path.to_vec(),
        about,
        subcommands,
        flags,
    });

    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() || sub.get_name() == "help" {
            continue;
        }
        let mut next = path.to_vec();
        next.push(sub.get_name().to_owned());
        collect_nodes(sub, &next, out);
    }
}

fn sanitize_desc(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ")
        .replace(['\'', '"', '[', ']'], "")
        .trim()
        .to_owned()
}

fn generate_bash(root: &Command) -> String {
    let mut nodes = Vec::new();
    collect_nodes(root, &[], &mut nodes);
    let bin = root.get_name();

    let mut out = String::new();
    out.push_str(&format!("# Bash completion for {bin}\n"));
    out.push_str(&format!("_{bin}_completions() {{\n"));
    out.push_str("  local cur prev cmd=\"\"\n");
    out.push_str("  COMPREPLY=()\n");
    out.push_str("  cur=\"${COMP_WORDS[COMP_CWORD]}\"\n");
    out.push_str("  prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n");
    out.push_str("  local i word\n");
    out.push_str("  for ((i=1; i<COMP_CWORD; i++)); do\n");
    out.push_str("    word=\"${COMP_WORDS[i]}\"\n");
    out.push_str("    case \"$word\" in\n");
    out.push_str("      -*) break ;;\n");
    out.push_str("      *) cmd=\"${cmd:+${cmd} }${word}\" ;;\n");
    out.push_str("    esac\n");
    out.push_str("  done\n\n");
    out.push_str("  case \"$cmd\" in\n");

    for node in &nodes {
        let key = node.path.join(" ");
        let mut words = node.subcommands.clone();
        for f in &node.flags {
            if let Some(l) = &f.long {
                words.push(format!("--{l}"));
            }
            if let Some(s) = f.short {
                words.push(format!("-{s}"));
            }
        }
        out.push_str(&format!("    \"{key}\")\n"));
        let mut has_prev_case = false;
        for f in &node.flags {
            if !f.possible_values.is_empty()
                && let Some(l) = &f.long
            {
                if !has_prev_case {
                    out.push_str("      case \"$prev\" in\n");
                    has_prev_case = true;
                }
                out.push_str(&format!(
                    "        --{l}) COMPREPLY=($(compgen -W \"{}\" -- \"$cur\")); return 0 ;;\n",
                    f.possible_values.join(" ")
                ));
            }
        }
        if has_prev_case {
            out.push_str("      esac\n");
        }
        out.push_str(&format!(
            "      COMPREPLY=($(compgen -W \"{}\" -- \"$cur\"))\n",
            words.join(" ")
        ));
        out.push_str("      return 0\n");
        out.push_str("      ;;\n");
    }

    out.push_str("  esac\n");
    out.push_str("}\n");
    out.push_str(&format!("complete -F _{bin}_completions {bin}\n"));
    out
}

fn generate_zsh(root: &Command) -> String {
    let mut nodes = Vec::new();
    collect_nodes(root, &[], &mut nodes);
    let bin = root.get_name();

    let mut out = String::new();
    out.push_str(&format!("#compdef {bin}\n\n"));
    out.push_str(&format!("_{bin}() {{\n"));
    out.push_str("  local curcontext=\"$curcontext\" state line\n");
    out.push_str("  local -a subcmds opts\n");
    out.push_str("  local -a cmd_path\n");
    out.push_str("  local i word\n");
    out.push_str("  for ((i=2; i<CURRENT; i++)); do\n");
    out.push_str("    word=\"${words[i]}\"\n");
    out.push_str("    [[ \"$word\" == -* ]] && break\n");
    out.push_str("    cmd_path+=(\"$word\")\n");
    out.push_str("  done\n");
    out.push_str("  local key=\"${(j: :)cmd_path}\"\n\n");
    out.push_str("  case \"$key\" in\n");

    let node_by_path: std::collections::HashMap<String, &CmdNode> =
        nodes.iter().map(|n| (n.path.join(" "), n)).collect();

    for node in &nodes {
        let key = node.path.join(" ");
        out.push_str(&format!("    '{key}')\n"));
        if !node.subcommands.is_empty() {
            out.push_str("      subcmds=(\n");
            for sub in &node.subcommands {
                let child_key = if key.is_empty() {
                    sub.clone()
                } else {
                    format!("{key} {sub}")
                };
                let desc = node_by_path
                    .get(&child_key)
                    .map(|n| n.about.as_str())
                    .unwrap_or("");
                out.push_str(&format!("        '{sub}:{desc}'\n"));
            }
            out.push_str("      )\n");
            out.push_str("      _describe -t commands 'command' subcmds\n");
        }
        if !node.flags.is_empty() {
            out.push_str("      opts=(\n");
            for f in &node.flags {
                let spec = if let Some(l) = &f.long {
                    format!("--{l}")
                } else if let Some(s) = f.short {
                    format!("-{s}")
                } else {
                    continue;
                };
                if !f.possible_values.is_empty() {
                    out.push_str(&format!(
                        "        '{spec}[{}]:value:({})'\n",
                        f.about,
                        f.possible_values.join(" ")
                    ));
                } else {
                    out.push_str(&format!("        '{spec}[{}]'\n", f.about));
                }
            }
            out.push_str("      )\n");
            out.push_str("      _arguments -s $opts\n");
        }
        out.push_str("      ;;\n");
    }

    out.push_str("  esac\n");
    out.push_str("}\n");
    out.push_str(&format!("_{bin} \"$@\"\n"));
    out
}

fn generate_fish(root: &Command) -> String {
    let mut nodes = Vec::new();
    collect_nodes(root, &[], &mut nodes);
    let bin = root.get_name();

    let mut out = String::new();
    out.push_str(&format!("# Fish completion for {bin}\n"));
    out.push_str(&format!("complete -c {bin} -f\n\n"));

    let node_by_path: std::collections::HashMap<String, &CmdNode> =
        nodes.iter().map(|n| (n.path.join(" "), n)).collect();

    for node in &nodes {
        let cond = if node.path.is_empty() {
            "__fish_use_subcommand".to_owned()
        } else {
            format!("__fish_seen_subcommand_from {}", node.path.last().unwrap())
        };
        for sub in &node.subcommands {
            let child_key = if node.path.is_empty() {
                sub.clone()
            } else {
                format!("{} {sub}", node.path.join(" "))
            };
            let desc = node_by_path
                .get(&child_key)
                .map(|n| n.about.as_str())
                .unwrap_or("");
            out.push_str(&format!(
                "complete -c {bin} -n '{cond}' -a '{sub}' -d '{desc}'\n"
            ));
        }
        for f in &node.flags {
            let mut parts = vec![format!("complete -c {bin} -n '{cond}'")];
            if let Some(s) = f.short {
                parts.push(format!("-s {s}"));
            }
            if let Some(l) = &f.long {
                parts.push(format!("-l {l}"));
            }
            if f.takes_value {
                parts.push("-r".to_owned());
            }
            if !f.possible_values.is_empty() {
                parts.push(format!("-a '{}'", f.possible_values.join(" ")));
            }
            if !f.about.is_empty() {
                parts.push(format!("-d '{}'", f.about));
            }
            out.push_str(&parts.join(" "));
            out.push('\n');
        }
    }
    out
}

fn generate_powershell(root: &Command) -> String {
    let mut nodes = Vec::new();
    collect_nodes(root, &[], &mut nodes);
    let bin = root.get_name();

    let mut out = String::new();
    out.push_str(&format!("# PowerShell completion for {bin}\n"));
    out.push_str(&format!(
        "Register-ArgumentCompleter -Native -CommandName '{bin}' -ScriptBlock {{\n"
    ));
    out.push_str("  param($wordToComplete, $commandAst, $cursorPosition)\n");
    out.push_str("  $words = @($commandAst.CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.Extent.Text })\n");
    out.push_str("  $path = @()\n");
    out.push_str("  foreach ($w in $words) {\n");
    out.push_str("    if ($w -like '-*' -or $w -eq $wordToComplete) { break }\n");
    out.push_str("    $path += $w\n");
    out.push_str("  }\n");
    out.push_str("  $key = ($path -join ' ')\n");
    out.push_str("  $candidates = switch ($key) {\n");

    for node in &nodes {
        let key = node.path.join(" ");
        let mut items = node.subcommands.clone();
        for f in &node.flags {
            if let Some(l) = &f.long {
                items.push(format!("--{l}"));
            }
        }
        let quoted: Vec<String> = items.into_iter().map(|i| format!("'{i}'")).collect();
        out.push_str(&format!("    '{key}' {{ @({}) }}\n", quoted.join(", ")));
    }

    out.push_str("    default { @() }\n");
    out.push_str("  }\n");
    out.push_str(
        "  $candidates | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n",
    );
    out.push_str(
        "    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n",
    );
    out.push_str("  }\n");
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn generates_completions_for_all_shells_with_nested_commands() {
        let cmd = crate::Cli::command();
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::Powershell] {
            let script = generate_completions(shell, &cmd);
            for expected in [
                "tacive",
                "cloud",
                "status",
                "logs",
                "completions",
                "serve",
                "explain",
                "login",
                "sources",
                "sessions",
                "tunnels",
                "budgets",
                "api",
                "tunnel",
            ] {
                assert!(
                    script.contains(expected),
                    "expected `{expected}` in {shell:?} completion script"
                );
            }
        }
    }
}
