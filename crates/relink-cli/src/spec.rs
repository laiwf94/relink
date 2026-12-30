//! The command table. Parsing, `--help` and the shell completion scripts
//! are all generated from it, so a command or flag cannot be added to one
//! and forgotten in the others.

/// A `--flag`, with or without a value.
#[derive(Debug)]
pub struct Flag {
    pub name: &'static str,
    /// The value's placeholder in help (`URL`), or None for a switch.
    pub value: Option<&'static str>,
    /// May be given more than once (each value is kept).
    pub repeat: bool,
    /// Values completion offers, if the set is fixed.
    pub choices: &'static [&'static str],
    pub help: &'static str,
}

/// A command a user can run, such as `links create`.
#[derive(Debug)]
pub struct Command {
    /// The words that name it: `["links", "create"]`.
    pub path: &'static [&'static str],
    /// Positional arguments, all required, in order.
    pub args: &'static [&'static str],
    pub flags: &'static [Flag],
    pub about: &'static str,
}

const fn switch(name: &'static str, help: &'static str) -> Flag {
    Flag {
        name,
        value: None,
        repeat: false,
        choices: &[],
        help,
    }
}

const fn value(name: &'static str, placeholder: &'static str, help: &'static str) -> Flag {
    Flag {
        name,
        value: Some(placeholder),
        repeat: false,
        choices: &[],
        help,
    }
}

const fn repeated(name: &'static str, placeholder: &'static str, help: &'static str) -> Flag {
    Flag {
        name,
        value: Some(placeholder),
        repeat: true,
        choices: &[],
        help,
    }
}

const fn choice(
    name: &'static str,
    placeholder: &'static str,
    choices: &'static [&'static str],
    help: &'static str,
) -> Flag {
    Flag {
        name,
        value: Some(placeholder),
        repeat: false,
        choices,
        help,
    }
}

/// Flags every command accepts.
pub const GLOBAL: &[Flag] = &[
    value(
        "server",
        "URL",
        "The relink server (default: RELINK_SERVER, then the one signed in to)",
    ),
    value(
        "workspace",
        "ID",
        "Act in this workspace (default: RELINK_WORKSPACE, then the key's own)",
    ),
    choice(
        "output",
        "FORMAT",
        &["table", "json"],
        "table (default) or json",
    ),
    switch("json", "The same as --output json"),
    switch("help", "Show help"),
];

const DOMAIN: Flag = value("domain", "HOST", "The custom domain the code is on");
const IF_MATCH: Flag = value(
    "if-match",
    "ETAG",
    "Only if the resource still has this ETag (412 otherwise)",
);

pub const SHELLS: &[&str] = &["bash", "zsh", "fish"];

pub const COMMANDS: &[Command] = &[
    Command {
        path: &["login"],
        args: &[],
        flags: &[repeated(
            "scope",
            "SCOPE",
            "Ask only for this scope (links:read, links:write, stats:read, conversions:write); \
             default every scope your role grants",
        )],
        about: "Sign in with a code approved in the console, and keep the API key it gives",
    },
    Command {
        path: &["logout"],
        args: &[],
        flags: &[],
        about: "Forget the stored API key",
    },
    Command {
        path: &["whoami"],
        args: &[],
        flags: &[],
        about: "Show the server, member, workspace and scopes signed in with",
    },
    Command {
        path: &["links", "list"],
        args: &[],
        flags: &[
            repeated(
                "tag",
                "TAG",
                "Only links with this tag (up to 5, all must match)",
            ),
            value("folder", "NAME", "Only links in this folder"),
            value(
                "search",
                "TEXT",
                "Only links whose code or destination contains TEXT",
            ),
            value("limit", "N", "Links per page, 1 to 100 (default 50)"),
            switch("all", "Fetch every page, not only the first"),
        ],
        about: "List links, newest first",
    },
    Command {
        path: &["links", "get"],
        args: &["CODE"],
        flags: &[DOMAIN],
        about: "Show a link",
    },
    Command {
        path: &["links", "create"],
        args: &["URL"],
        flags: &[
            value("code", "CODE", "The code to use instead of a random one"),
            DOMAIN,
            repeated("tag", "TAG", "Tag the link"),
            value("folder", "NAME", "Put the link in a folder"),
            value(
                "expires-at",
                "TIME",
                "Stop redirecting at this RFC 3339 time",
            ),
            value("max-clicks", "N", "Stop redirecting after N clicks"),
            choice(
                "redirect-type",
                "STATUS",
                &["301", "302", "307", "308"],
                "The redirect status (default 302)",
            ),
            value(
                "idempotency-key",
                "KEY",
                "Your own key, to retry this create safely",
            ),
        ],
        about: "Create a link",
    },
    Command {
        path: &["links", "update"],
        args: &["CODE"],
        flags: &[
            DOMAIN,
            value("url", "URL", "Send visitors here instead"),
            switch("enable", "Start redirecting again"),
            switch("disable", "Stop redirecting"),
            repeated("tag", "TAG", "Replace the tags"),
            switch("clear-tags", "Remove every tag"),
            value("folder", "NAME", "Move to this folder (empty for none)"),
            value(
                "expires-at",
                "TIME",
                "Stop redirecting at this RFC 3339 time",
            ),
            value("max-clicks", "N", "Stop redirecting after N clicks"),
            IF_MATCH,
        ],
        about: "Change a link",
    },
    Command {
        path: &["links", "delete"],
        args: &["CODE"],
        flags: &[DOMAIN, IF_MATCH],
        about: "Delete a link",
    },
    Command {
        path: &["domains", "list"],
        args: &[],
        flags: &[],
        about: "List custom domains",
    },
    Command {
        path: &["domains", "get"],
        args: &["HOST"],
        flags: &[],
        about: "Show a custom domain",
    },
    Command {
        path: &["domains", "add"],
        args: &["HOST"],
        flags: &[],
        about: "Add a custom domain, and show the TXT record that proves it is yours",
    },
    Command {
        path: &["domains", "verify"],
        args: &["HOST"],
        flags: &[],
        about: "Look up the domain's TXT record now",
    },
    Command {
        path: &["domains", "delete"],
        args: &["HOST"],
        flags: &[IF_MATCH],
        about: "Remove a custom domain",
    },
    Command {
        path: &["imports", "create"],
        args: &["FILE"],
        flags: &[
            choice(
                "format",
                "FORMAT",
                &["csv", "ndjson"],
                "csv or ndjson (default: from the file's extension)",
            ),
            switch("wait", "Wait for the import to finish and show its errors"),
        ],
        about: "Import links from a CSV or NDJSON file (- for standard input)",
    },
    Command {
        path: &["imports", "get"],
        args: &["ID"],
        flags: &[switch("wait", "Wait for the import to finish")],
        about: "Show an import's progress and the rows that failed",
    },
    Command {
        path: &["stats"],
        args: &["CODE"],
        flags: &[
            DOMAIN,
            value(
                "from",
                "DATE",
                "First day, YYYY-MM-DD (default 29 days before --to)",
            ),
            value("to", "DATE", "Last day, YYYY-MM-DD (default today, UTC)"),
        ],
        about: "Clicks per day and by country, device and referrer",
    },
    Command {
        path: &["completions"],
        args: &["SHELL"],
        flags: &[],
        about: "Print a completion script for bash, zsh or fish",
    },
];

/// The distinct first words, in table order: `login`, `links`, ...
pub fn groups() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for c in COMMANDS {
        if !out.contains(&c.path[0]) {
            out.push(c.path[0]);
        }
    }
    out
}

/// The commands under a first word.
pub fn under(group: &str) -> impl Iterator<Item = &'static Command> {
    COMMANDS.iter().filter(move |c| c.path[0] == group)
}

/// A group's description for help: a command's own, or the subcommands'.
pub fn group_about(group: &str) -> String {
    let cmds: Vec<_> = under(group).collect();
    match cmds.as_slice() {
        [c] if c.path.len() == 1 => c.about.to_owned(),
        _ => {
            let subs: Vec<&str> = cmds.iter().map(|c| c.path[1]).collect();
            format!("{} ({})", capitalise(group), subs.join(", "))
        }
    }
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_is_unique_and_no_flag_shadows_a_global() {
        for (i, a) in COMMANDS.iter().enumerate() {
            for b in &COMMANDS[i + 1..] {
                assert_ne!(a.path, b.path);
            }
            for f in a.flags {
                assert!(
                    GLOBAL.iter().all(|g| g.name != f.name),
                    "{:?} --{}",
                    a.path,
                    f.name
                );
                assert!(f.choices.is_empty() || f.value.is_some());
            }
            // A group is either one command or a set of subcommands.
            let same: Vec<_> = under(a.path[0]).collect();
            assert!(same.len() == 1 || same.iter().all(|c| c.path.len() == 2));
        }
    }

    #[test]
    fn groups_keep_table_order() {
        assert_eq!(
            groups(),
            [
                "login",
                "logout",
                "whoami",
                "links",
                "domains",
                "imports",
                "stats",
                "completions"
            ]
        );
        assert_eq!(
            group_about("links"),
            "Links (list, get, create, update, delete)"
        );
        assert_eq!(group_about("stats"), COMMANDS[15].about);
        assert_eq!(capitalise(""), "");
    }
}
