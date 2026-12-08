mod client;
mod host;
mod http;
mod net;
mod notify;
mod pcr;
mod secrets;
mod spec;
mod update;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

pub const STATE: &str = "/data/state";

const COMMANDS: &[(&str, &str)] = &[
    ("status", "host and container overview"),
    ("plan", "show what apply would change [containers]"),
    ("apply", "reconcile containers with the repo [containers]"),
    ("build", "rebuild local images and recreate their containers <containers>"),
    ("pull", "pull newer images and recreate changed containers [containers]"),
    ("start", "start containers <containers>"),
    ("stop", "stop containers <containers>"),
    ("restart", "restart containers <containers>"),
    ("reset", "recreate containers from their declaration (volumes are kept) <containers>"),
    ("logs", "show container logs <container> [-f]"),
    ("exec", "run a command on the host, or in a container: [container] [-t] -- argv"),
    ("attach", "attach to a container's main process (tty = true, interactive = true); Ctrl-P Ctrl-Q detaches <container>"),
    ("cnc", "log into the host's cnc container; `cnc reset` rebuilds it from scratch"),
    ("copy-bin", "replace the host's infra binary (its daemon restarts; packages change only with regenerate) <path>"),
    ("reboot", "reboot the host (into a newly regenerated root, if one is staged)"),
    ("prune", "remove unused images and build cache"),
    ("notify", "send a test alert through each of ntfy and email host.toml's [notify] sets [text]"),
    ("regenerate", "build a fresh root from the repo, activated by the next reboot [--infra-bin <path>]"),
    ("install", "build an installer disk image locally [--infra-bin <path>]"),
    ("unlock", "send the LUKS key (derived from the client key) to a host waiting in its initramfs"),
    ("recovery-key", "print the host's LUKS key (derived from the client key), to open its disk elsewhere"),
    ("sync", "send the client key and host addresses to the host (for its cnc)"),
];

pub mod ui {
    use std::sync::OnceLock;

    pub fn enabled() -> bool {
        static ON: OnceLock<bool> = OnceLock::new();
        *ON.get_or_init(|| {
            std::env::var_os("NO_COLOR").is_none()
                && (std::env::var_os("INFRA_COLOR").is_some() || unsafe { libc::isatty(1) } == 1)
        })
    }
    pub fn paint(code: &str, s: &str) -> String {
        if enabled() { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }
    pub fn bold(s: &str) -> String { paint("1", s) }
    pub fn dim(s: &str) -> String { paint("2", s) }
    pub fn red(s: &str) -> String { paint("31", s) }
    pub fn green(s: &str) -> String { paint("32", s) }
    pub fn yellow(s: &str) -> String { paint("33", s) }
    pub fn blue(s: &str) -> String { paint("34", s) }
    pub fn cyan(s: &str) -> String { paint("36", s) }
    pub fn header(title: &str) {
        let line = "━".repeat(56usize.saturating_sub(title.chars().count()));
        println!("{} {} {}", cyan("━━"), bold(&cyan(title)), cyan(&line));
    }
    pub fn step(icon: &str, name: &str, msg: &str) {
        println!("  {icon} {:<22} {msg}", bold(name));
    }
}

/// Errors that say what they are about: `.at(path)` makes "path: error".
pub trait At<T> {
    fn at(self, what: impl std::fmt::Display) -> Result<T>;
}

impl<T, E: std::fmt::Display> At<T> for std::result::Result<T, E> {
    fn at(self, what: impl std::fmt::Display) -> Result<T> {
        self.map_err(|e| format!("{what}: {e}").into())
    }
}

pub fn read_trimmed(path: impl AsRef<std::path::Path>) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

pub fn die(msg: &str) -> ! {
    eprintln!("{} {msg}", ui::red(&ui::bold("error:")));
    std::process::exit(1)
}

/// Resolves `input` to an exact or unique-prefix match; lists every candidate when ambiguous.
pub fn resolve<'a>(kind: &str, input: &str, options: &[&'a str]) -> &'a str {
    if let Some(o) = options.iter().find(|o| **o == input) {
        return o;
    }
    let found: Vec<&str> = options.iter().copied().filter(|o| o.starts_with(input)).collect();
    match found.as_slice() {
        [one] => one,
        [] => die(&format!("unknown {kind} '{input}' (expected one of: {})", options.join(", "))),
        many => {
            eprintln!("{} '{input}' matches several {kind}s:", ui::yellow("ambiguous"));
            for m in many {
                eprintln!("  {} {}{}", ui::dim("•"), ui::bold(input), &m[input.len()..]);
            }
            std::process::exit(2)
        }
    }
}

fn usage(hosts: &[String]) -> ! {
    println!("{} {}", ui::bold("usage:"), "infra <host|all> <command> [args]   (unique prefixes work everywhere)");
    println!("       infra secrets [encrypt | set <section.enc_name>] (edit secrets.toml) | infra rotate (replace the client key everywhere)");
    println!("       infra update [images] [--check] (pin images to their newest tag of the same shape)");
    println!("       infra keygen [file] | infra daemon | infra local <command>\n");
    println!("{} {}", ui::bold("hosts:"), hosts.join(", "));
    println!("{}", ui::bold("commands:"));
    for (c, h) in COMMANDS {
        println!("  {:<12} {}", ui::cyan(c), ui::dim(h));
    }
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("daemon") => host::daemon(args.get(1)),
        Some("local") => host::local(&args[1..]),
        Some("keygen") => {
            let path = args.get(1).cloned().unwrap_or_else(client::default_key_path);
            if std::path::Path::new(&path).exists() {
                die(&format!("{path} already exists"));
            }
            let (key, public) = net::keygen();
            host::write_private(&path, format!("{key}\n").as_bytes()).unwrap_or_else(|e| die(&e.to_string()));
            println!("{} {path}\n{public}", ui::green("✔ wrote"));
            0
        }
        Some(cmd @ ("secrets" | "rotate" | "update")) => {
            let repo = client::Repo::find().unwrap_or_else(|| die(&format!("`{cmd}` works on the repo: run it inside the infra repo (or set INFRA_REPO)")));
            let r = match cmd {
                "secrets" => client::secrets(&repo, &args[1..]),
                "rotate" => client::rotate(&repo),
                _ => update::update(&repo, &args[1..]),
            };
            r.unwrap_or_else(|e| die(&e.to_string()))
        }
        _ => {
            // `infra ... | head` should end quietly, not panic on a closed pipe.
            unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
            let repo = client::Repo::find();
            let mut hosts = client::known_hosts();
            hosts.extend(repo.iter().flat_map(|r| r.hosts()));
            hosts.sort();
            hosts.dedup();
            let names: Vec<&str> = hosts.iter().map(String::as_str).chain(["all"]).collect();
            let (Some(h), Some(c)) = (args.first(), args.get(1)) else { usage(&hosts) };
            let host = resolve("host", h, &names);
            let cmds: Vec<&str> = COMMANDS.iter().map(|c| c.0).collect();
            let cmd = resolve("command", c, &cmds);
            let targets: Vec<&str> = if host == "all" { hosts.iter().map(String::as_str).collect() } else { vec![host] };
            let mut worst = 0;
            for t in &targets {
                if targets.len() > 1 {
                    ui::header(t);
                }
                let code = client::run(repo.as_ref(), t, cmd, &args[2..]).unwrap_or_else(|e| die(&e.to_string()));
                worst = worst.max(code);
            }
            worst
        }
    };
    std::process::exit(code)
}
