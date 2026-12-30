//! Reads the command line against the command table in `spec.rs`.
//!
//! The grammar is small on purpose: one or two command words, then
//! positional arguments and `--flag`, `--flag value` or `--flag=value` in
//! any order, `--` to end flags, `-h` for `--help`. Anything the table
//! does not know is a usage error naming it.

use std::collections::BTreeMap;

use crate::spec::{COMMANDS, Command, Flag, GLOBAL};

/// What the command line asked for.
#[derive(Debug, PartialEq)]
pub enum Parsed {
    Run(Invocation),
    /// `--help` (or no command): help for these leading words.
    Help(Vec<String>),
    Version,
}

/// A command and its arguments, checked against the table.
#[derive(Debug)]
pub struct Invocation {
    pub command: &'static Command,
    pub args: Vec<String>,
    /// Every flag given, global or the command's, by name. A switch has
    /// one empty value per use.
    pub flags: BTreeMap<&'static str, Vec<String>>,
}

impl PartialEq for Invocation {
    fn eq(&self, other: &Self) -> bool {
        self.command.path == other.command.path
            && self.args == other.args
            && self.flags == other.flags
    }
}

impl Invocation {
    /// The last value of a flag.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.flags
            .get(name)
            .and_then(|v| v.last())
            .map(String::as_str)
    }

    /// Every value of a repeatable flag.
    pub fn values(&self, name: &str) -> &[String] {
        self.flags.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn has(&self, name: &str) -> bool {
        self.flags.contains_key(name)
    }

    /// A flag's value as a number, or a usage error.
    pub fn number(&self, name: &str) -> Result<Option<i64>, String> {
        self.value(name)
            .map(|v| {
                v.parse::<i64>()
                    .map_err(|_| format!("--{name} must be a whole number, not {v:?}"))
            })
            .transpose()
    }
}

pub fn parse(argv: &[String]) -> Result<Parsed, String> {
    // First pass: the command words, which come before anything else.
    let mut words: Vec<String> = Vec::new();
    let mut rest = argv;
    while let Some((first, tail)) = rest.split_first() {
        if first.starts_with('-') || words.len() == 2 {
            break;
        }
        let candidate: Vec<String> = words.iter().chain([first]).cloned().collect();
        let matches = |c: &Command| {
            c.path.len() >= candidate.len() && c.path.iter().zip(&candidate).all(|(a, b)| a == b)
        };
        if !COMMANDS.iter().any(matches) {
            break;
        }
        let complete = COMMANDS
            .iter()
            .any(|c| matches(c) && c.path.len() == candidate.len());
        words = candidate;
        rest = tail;
        if complete {
            break;
        }
    }
    let wants_help = rest
        .iter()
        .take_while(|a| *a != "--")
        .any(|a| a == "--help" || a == "-h");
    if words.is_empty() {
        return match rest.first().map(String::as_str) {
            None => Ok(Parsed::Help(vec![])),
            Some("--version" | "-V") => Ok(Parsed::Version),
            Some(_) if wants_help => Ok(Parsed::Help(vec![])),
            Some(other) if other.starts_with('-') => Err(format!(
                "{other} needs a command first; see relink-cli --help"
            )),
            Some(other) => Err(format!("unknown command {other:?}; see relink-cli --help")),
        };
    }
    let path: Vec<&str> = words.iter().map(String::as_str).collect();
    let Some(command) = COMMANDS.iter().find(|c| c.path == path.as_slice()) else {
        // A group named without its subcommand, or with an unknown one.
        if wants_help || rest.is_empty() {
            return Ok(Parsed::Help(words));
        }
        let subs: Vec<&str> = COMMANDS
            .iter()
            .filter(|c| c.path[0] == path[0])
            .map(|c| c.path[1])
            .collect();
        return Err(format!(
            "unknown command {:?} for {}; expected one of {}",
            rest[0],
            path[0],
            subs.join(", ")
        ));
    };
    if wants_help {
        return Ok(Parsed::Help(words));
    }

    let mut args = Vec::new();
    let mut flags: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut iter = rest.iter();
    let mut flags_done = false;
    while let Some(a) = iter.next() {
        if flags_done || !a.starts_with("--") || a == "-" {
            if a.starts_with('-') && a != "-" && !flags_done {
                return Err(format!("unknown flag {a:?}; flags are spelt --name"));
            }
            args.push(a.clone());
            continue;
        }
        if a == "--" {
            flags_done = true;
            continue;
        }
        let body = &a[2..];
        let (name, inline) = match body.split_once('=') {
            Some((n, v)) => (n, Some(v.to_owned())),
            None => (body, None),
        };
        let flag = find_flag(command, name).ok_or_else(|| {
            format!(
                "unknown flag --{name} for {}; see relink-cli {} --help",
                command.path.join(" "),
                command.path.join(" ")
            )
        })?;
        let v = match (flag.value, inline) {
            (None, None) => String::new(),
            (None, Some(_)) => return Err(format!("--{name} takes no value")),
            (Some(_), Some(v)) => v,
            (Some(p), None) => iter
                .next()
                .cloned()
                .ok_or_else(|| format!("--{name} needs a value ({p})"))?,
        };
        if !flag.choices.is_empty() && !flag.choices.contains(&v.as_str()) {
            return Err(format!(
                "--{name} must be one of {}, not {v:?}",
                flag.choices.join(", ")
            ));
        }
        let entry = flags.entry(flag.name).or_default();
        if !entry.is_empty() && !flag.repeat {
            return Err(format!("--{name} given more than once"));
        }
        entry.push(v);
    }
    if args.len() != command.args.len() {
        let usage = usage_line(command);
        return Err(if args.len() < command.args.len() {
            format!(
                "missing {}; usage: {usage}",
                command.args[args.len()..].join(" ")
            )
        } else {
            format!(
                "unexpected argument {:?}; usage: {usage}",
                args[command.args.len()]
            )
        });
    }
    Ok(Parsed::Run(Invocation {
        command,
        args,
        flags,
    }))
}

fn find_flag(command: &Command, name: &str) -> Option<&'static Flag> {
    let own: &'static [Flag] = command.flags;
    own.iter().chain(GLOBAL.iter()).find(|f| f.name == name)
}

/// `relink-cli links create URL [flags]`.
pub fn usage_line(command: &Command) -> String {
    let mut s = format!("relink-cli {}", command.path.join(" "));
    for a in command.args {
        s.push(' ');
        s.push_str(a);
    }
    s.push_str(" [flags]");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(line: &str) -> Result<Parsed, String> {
        let argv: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        parse(&argv)
    }

    fn run(line: &str) -> Invocation {
        match p(line) {
            Ok(Parsed::Run(i)) => i,
            other => panic!("{line}: {other:?}"),
        }
    }

    #[test]
    fn commands_flags_and_arguments_in_any_order() {
        let i = run("links create --tag a https://example.com --tag=b --json --code spring");
        assert_eq!(i.command.path, ["links", "create"]);
        assert_eq!(i.args, ["https://example.com"]);
        assert_eq!(i.values("tag"), ["a", "b"]);
        assert_eq!(i.value("code"), Some("spring"));
        assert!(i.has("json"));
        assert!(!i.has("domain"));
        assert_eq!(i.values("domain"), [] as [String; 0]);

        let i = run("links list --limit 5 --server http://x");
        assert_eq!(i.number("limit"), Ok(Some(5)));
        assert_eq!(i.value("server"), Some("http://x"));
        assert_eq!(i.number("folder"), Ok(None));
        let i = run("links list --limit five");
        assert!(i.number("limit").unwrap_err().contains("whole number"));

        // After --, a dash is an argument; so is a lone -.
        let i = run("links get -- --odd");
        assert_eq!(i.args, ["--odd"]);
        let i = run("imports create -");
        assert_eq!(i.args, ["-"]);
        assert_eq!(run("whoami").command.path, ["whoami"]);
    }

    #[test]
    fn help_and_version() {
        assert_eq!(p(""), Ok(Parsed::Help(vec![])));
        assert_eq!(p("--help"), Ok(Parsed::Help(vec![])));
        assert_eq!(p("-h --json"), Ok(Parsed::Help(vec![])));
        assert_eq!(p("--version"), Ok(Parsed::Version));
        assert_eq!(p("-V"), Ok(Parsed::Version));
        assert_eq!(p("links"), Ok(Parsed::Help(vec!["links".into()])));
        assert_eq!(p("links -h"), Ok(Parsed::Help(vec!["links".into()])));
        assert_eq!(
            p("links create --help"),
            Ok(Parsed::Help(vec!["links".into(), "create".into()]))
        );
        // --help after -- is an argument, not a request for help.
        assert_eq!(run("links get -- --help").args, ["--help"]);
    }

    #[test]
    fn mistakes_name_what_is_wrong() {
        let err = |line: &str| p(line).unwrap_err();
        assert!(err("frobnicate").contains("unknown command \"frobnicate\""));
        assert!(err("--json").contains("needs a command first"));
        assert!(err("links frob").contains("expected one of list, get, create, update, delete"));
        assert!(
            err("links get").contains("missing CODE; usage: relink-cli links get CODE [flags]")
        );
        assert!(err("links get a b").contains("unexpected argument \"b\""));
        assert!(err("links list --nope").contains("unknown flag --nope for links list"));
        assert!(err("links list -x").contains("unknown flag \"-x\""));
        assert!(err("links list --all=yes").contains("--all takes no value"));
        assert!(err("links list --limit").contains("--limit needs a value (N)"));
        assert!(err("links list --folder a --folder b").contains("given more than once"));
        assert!(err("links list --output xml").contains("one of table, json"));
    }
}
