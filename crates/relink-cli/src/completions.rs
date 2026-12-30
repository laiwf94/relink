//! Completion scripts for bash, zsh and fish, written from the command
//! table: command words, each command's flags and the global ones, the
//! values of flags with a fixed set, and file names for an import.

use crate::spec::{COMMANDS, Flag, GLOBAL, SHELLS, group_about, groups, under};

pub fn script(shell: &str) -> Option<String> {
    match shell {
        "bash" => Some(bash()),
        "zsh" => Some(zsh()),
        "fish" => Some(fish()),
        _ => None,
    }
}

/// Every flag, once, with the choices it offers.
fn all_flags() -> Vec<&'static Flag> {
    let mut out: Vec<&'static Flag> = Vec::new();
    for f in GLOBAL
        .iter()
        .chain(COMMANDS.iter().flat_map(|c| c.flags.iter()))
    {
        if !out.iter().any(|o| o.name == f.name) {
            out.push(f);
        }
    }
    out
}

/// The words offered after a command path ("" for none yet).
fn candidates(path: &str) -> Vec<String> {
    let globals = GLOBAL.iter().map(|f| format!("--{}", f.name));
    if path.is_empty() {
        let mut v: Vec<String> = groups().into_iter().map(str::to_owned).collect();
        v.extend(["--help".to_owned(), "--version".to_owned()]);
        return v;
    }
    if let Some(c) = COMMANDS.iter().find(|c| c.path.join(" ") == path) {
        let mut v: Vec<String> = c.flags.iter().map(|f| format!("--{}", f.name)).collect();
        v.extend(globals);
        if c.path == ["completions"] {
            v.extend(SHELLS.iter().map(|s| s.to_string()));
        }
        return v;
    }
    under(path).map(|c| c.path[1].to_owned()).collect()
}

/// Every path a completion can be at: "", each group, each command.
fn paths() -> Vec<String> {
    let mut v = vec![String::new()];
    for g in groups() {
        v.push(g.to_owned());
        for c in under(g).filter(|c| c.path.len() == 2) {
            v.push(c.path.join(" "));
        }
    }
    v
}

/// Commands whose argument is a file name.
fn takes_file(path: &str) -> bool {
    path == "imports create"
}

fn bash() -> String {
    let known: Vec<String> = paths()
        .iter()
        .skip(1)
        .map(|p| format!("\" {p}\""))
        .collect();
    let mut s = String::from(
        "# bash completion for relink-cli\n\
         # Load with: source <(relink-cli completions bash)\n\
         _relink_cli() {\n    \
             local cur=\"${COMP_WORDS[COMP_CWORD]}\" prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n    \
             local p=\"\" i\n    \
             for ((i = 1; i < COMP_CWORD; i++)); do\n        \
                 case \"$p ${COMP_WORDS[i]}\" in\n            ",
    );
    s.push_str(&known.join("|"));
    s.push_str(
        ") p=\"$p ${COMP_WORDS[i]}\" ;;\n            \
                 *) break ;;\n        \
             esac\n    \
         done\n    \
         p=\"${p# }\"\n    \
         case \"$prev\" in\n",
    );
    for f in all_flags().iter().filter(|f| f.value.is_some()) {
        if f.choices.is_empty() {
            s.push_str(&format!("        --{}) COMPREPLY=(); return ;;\n", f.name));
        } else {
            s.push_str(&format!(
                "        --{}) COMPREPLY=($(compgen -W \"{}\" -- \"$cur\")); return ;;\n",
                f.name,
                f.choices.join(" ")
            ));
        }
    }
    s.push_str("    esac\n    local words=\"\"\n    case \"$p\" in\n");
    for p in paths() {
        s.push_str(&format!(
            "        \"{p}\") words=\"{}\" ;;\n",
            candidates(&p).join(" ")
        ));
    }
    s.push_str("    esac\n    COMPREPLY=($(compgen -W \"$words\" -- \"$cur\"))\n");
    for p in paths().iter().filter(|p| takes_file(p)) {
        s.push_str(&format!(
            "    if [[ \"$p\" == \"{p}\" && \"$cur\" != -* ]]; then\n        \
                 COMPREPLY+=($(compgen -f -- \"$cur\"))\n    \
             fi\n"
        ));
    }
    s.push_str("}\ncomplete -o default -F _relink_cli relink-cli\n");
    s
}

fn zsh() -> String {
    let known: Vec<String> = paths()
        .iter()
        .skip(1)
        .map(|p| format!("\" {p}\""))
        .collect();
    let mut s = String::from(
        "#compdef relink-cli\n\
         # Load with: source <(relink-cli completions zsh), or save as _relink-cli in $fpath\n\
         _relink_cli() {\n  \
             local p=\"\" w i\n  \
             for ((i = 2; i < CURRENT; i++)); do\n    \
                 w=${words[i]}\n    \
                 case \"$p $w\" in\n      (",
    );
    s.push_str(&known.join("|"));
    s.push_str(
        ") p=\"$p $w\" ;;\n      \
                 (*) break ;;\n    \
             esac\n  \
         done\n  \
         p=${p# }\n  \
         case ${words[CURRENT-1]} in\n",
    );
    for f in all_flags().iter().filter(|f| f.value.is_some()) {
        if f.choices.is_empty() {
            s.push_str(&format!(
                "    (--{}) _message '{}'; return ;;\n",
                f.name,
                f.value.unwrap_or_default()
            ));
        } else {
            s.push_str(&format!(
                "    (--{}) compadd -- {}; return ;;\n",
                f.name,
                f.choices.join(" ")
            ));
        }
    }
    s.push_str("  esac\n  local -a cands\n  case $p in\n");
    for p in paths() {
        s.push_str(&format!(
            "    (\"{p}\") cands=({}) ;;\n",
            candidates(&p).join(" ")
        ));
    }
    s.push_str("  esac\n");
    for p in paths().iter().filter(|p| takes_file(p)) {
        s.push_str(&format!(
            "  if [[ $p == \"{p}\" && ${{words[CURRENT]}} != -* ]]; then _files; fi\n"
        ));
    }
    s.push_str(
        "  compadd -- $cands\n\
         }\n\
         if [[ $funcstack[1] == _relink_cli ]]; then\n  \
             _relink_cli \"$@\"\n\
         else\n  \
             compdef _relink_cli relink-cli\n\
         fi\n",
    );
    s
}

/// A fish single-quoted string.
fn fish_quote(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn fish_flag(cond: Option<&str>, f: &Flag) -> String {
    let mut s = String::from("complete -c relink-cli");
    if let Some(c) = cond {
        s.push_str(&format!(" -n {}", fish_quote(c)));
    }
    s.push_str(&format!(" -l {}", f.name));
    if f.value.is_some() {
        if f.choices.is_empty() {
            s.push_str(" -r");
        } else {
            s.push_str(&format!(" -xa {}", fish_quote(&f.choices.join(" "))));
        }
    }
    s.push_str(&format!(" -d {}\n", fish_quote(f.help)));
    s
}

fn fish() -> String {
    let mut s = String::from(
        "# fish completion for relink-cli\n\
         # Load with: relink-cli completions fish | source\n\
         complete -c relink-cli -f\n",
    );
    for f in GLOBAL {
        s.push_str(&fish_flag(None, f));
    }
    s.push_str(
        "complete -c relink-cli -n '__fish_use_subcommand' -l version -d 'Show the version'\n",
    );
    for g in groups() {
        s.push_str(&format!(
            "complete -c relink-cli -n '__fish_use_subcommand' -a {g} -d {}\n",
            fish_quote(&group_about(g))
        ));
        let cmds: Vec<_> = under(g).collect();
        let subs: Vec<&str> = cmds
            .iter()
            .filter(|c| c.path.len() == 2)
            .map(|c| c.path[1])
            .collect();
        for c in &cmds {
            let cond = if c.path.len() == 2 {
                s.push_str(&format!(
                    "complete -c relink-cli -n {} -a {} -d {}\n",
                    fish_quote(&format!(
                        "__fish_seen_subcommand_from {g}; and not __fish_seen_subcommand_from {}",
                        subs.join(" ")
                    )),
                    c.path[1],
                    fish_quote(c.about)
                ));
                format!(
                    "__fish_seen_subcommand_from {g}; and __fish_seen_subcommand_from {}",
                    c.path[1]
                )
            } else {
                format!("__fish_seen_subcommand_from {g}")
            };
            for f in c.flags {
                s.push_str(&fish_flag(Some(&cond), f));
            }
            if takes_file(&c.path.join(" ")) {
                s.push_str(&format!(
                    "complete -c relink-cli -n {} -F\n",
                    fish_quote(&cond)
                ));
            }
            if c.path == ["completions"] {
                s.push_str(&format!(
                    "complete -c relink-cli -n {} -a {}\n",
                    fish_quote(&cond),
                    fish_quote(&SHELLS.join(" "))
                ));
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command as Proc;

    #[test]
    fn a_flag_offers_the_same_choices_wherever_it_appears() {
        for f in GLOBAL
            .iter()
            .chain(COMMANDS.iter().flat_map(|c| c.flags.iter()))
        {
            let first = all_flags().into_iter().find(|o| o.name == f.name).unwrap();
            assert_eq!(first.choices, f.choices, "--{}", f.name);
            assert_eq!(first.value.is_some(), f.value.is_some(), "--{}", f.name);
        }
    }

    #[test]
    fn every_script_names_every_command_and_flag() {
        assert_eq!(script("tcsh"), None);
        for shell in SHELLS {
            let s = script(shell).unwrap();
            for c in COMMANDS {
                for w in c.path {
                    assert!(s.contains(w), "{shell}: {w}");
                }
                for f in c.flags {
                    assert!(s.contains(f.name), "{shell}: --{}", f.name);
                }
            }
            assert!(s.contains("relink-cli"));
        }
        let fish = script("fish").unwrap();
        assert!(
            fish.contains("-d 'Look up the domain\\'s TXT record now'"),
            "{fish}"
        );
        assert_eq!(fish_quote("a\\b"), "'a\\\\b'");
    }

    /// Runs bash's completion function as bash would for `line`, the cursor
    /// at its end, and returns what it offers.
    fn complete(line: &str) -> Vec<String> {
        let words: Vec<String> = shell_words(line);
        let cword = words.len() - 1;
        let script = format!(
            "{}\nCOMP_WORDS=({})\nCOMP_CWORD={cword}\n_relink_cli\nprintf '%s\\n' \"${{COMPREPLY[@]}}\"\n",
            bash(),
            words
                .iter()
                .map(|w| format!("'{w}'"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let out = Proc::new("bash")
            .arg("-c")
            .arg(script)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("bash");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Splits on spaces, keeping a trailing empty word for a trailing space.
    fn shell_words(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn bash_completes_commands_flags_values_and_files() {
        if Proc::new("bash").arg("--version").output().is_err() {
            eprintln!("skipping: no bash");
            return;
        }
        let out = Proc::new("bash")
            .arg("-n")
            .arg("-c")
            .arg(bash())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        assert_eq!(complete("relink-cli l"), ["login", "logout", "links"]);
        assert_eq!(
            complete("relink-cli links "),
            ["list", "get", "create", "update", "delete"]
        );
        assert_eq!(complete("relink-cli links cr"), ["create"]);
        assert_eq!(complete("relink-cli links create --m"), ["--max-clicks"]);
        assert_eq!(
            complete("relink-cli links create --redirect-type 30"),
            ["301", "302", "307", "308"]
        );
        assert_eq!(complete("relink-cli stats x --out"), ["--output"]);
        assert_eq!(complete("relink-cli --output j"), ["json"]);
        assert!(complete("relink-cli links create --server ").is_empty());
        assert_eq!(complete("relink-cli completions f"), ["fish"]);
        assert_eq!(complete("relink-cli imports create --f"), ["--format"]);
        // A file name for an import: this crate's Cargo.toml.
        assert!(complete("relink-cli imports create Car").contains(&"Cargo.toml".to_owned()));
        assert_eq!(complete("relink-cli nope "), complete("relink-cli "));
    }

    #[test]
    fn zsh_and_fish_scripts_parse_where_those_shells_are_installed() {
        for (shell, text) in [("zsh", zsh()), ("fish", fish())] {
            let Ok(out) = Proc::new(shell).arg("-n").arg("-c").arg(&text).output() else {
                eprintln!("skipping: no {shell}");
                continue;
            };
            assert!(
                out.status.success(),
                "{shell}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
