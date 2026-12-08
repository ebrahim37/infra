// Declarations: the raw sources a client uploads, and their rendering into containers, which the
// host does at every apply and boot with values from its encrypted secrets.toml (see secrets.rs).
use crate::host::{FILES, SECRETS, VOLUMES};
use crate::{ui, At, Result, STATE};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// One declaration as found in the repo: its TOML text and the `./` files it uses (the
/// executable ones also in `exec`).
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Source {
    pub name: String,
    pub toml: String,
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub exec: BTreeSet<String>,
    pub build: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Manifest {
    pub host: String,
    pub sources: Vec<Source>,
    /// host.toml's `[notify]`, not rendered yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<Notify>,
}

/// What a host should run: its rendered containers and where its alerts go.
#[derive(Serialize, Deserialize, Default)]
pub struct Desired {
    pub containers: Vec<Container>,
    pub notify: Option<Notify>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct File {
    pub path: String,
    pub data: String,
    pub secret: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exec: bool,
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Container {
    pub name: String,
    pub rootless: bool,
    pub image: String,
    pub build: Option<String>,
    pub args: Vec<String>,
    pub cmd: Vec<String>,
    pub after: Vec<String>,
    pub pre: Vec<Vec<String>>,
    pub post: Vec<Vec<String>>,
    pub volumes: Vec<String>,
    pub files: Vec<File>,
    pub login: Vec<String>,
    pub health: bool,
    pub file_owner: Option<u32>,
    // New fields are left out while unset: the serialized container is its revision.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_args: Vec<String>,
}

/// host.toml's `[notify]` table (see notify.rs): ntfy, email or both.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Notify {
    pub ntfy: Option<String>,
    pub email: Option<Email>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Email {
    /// smtps://host[:port]
    pub smtp: String,
    pub user: String,
    pub password: String,
    /// May be "Name <address>".
    pub from: String,
    pub to: String,
}

pub fn strings(v: &toml::Value, key: &str) -> Result<Vec<String>> {
    match v {
        toml::Value::String(s) => Ok(vec![s.clone()]),
        toml::Value::Array(a) => a.iter().map(|x| x.as_str().map(String::from).ok_or_else(|| format!("{key}: expected strings").into())).collect(),
        _ => Err(format!("{key}: expected a string or an array of strings").into()),
    }
}

/// `dst[:options]` with `ro` instead of any `rw`.
fn read_only(rest: &str) -> String {
    let (dst, opts) = rest.split_once(':').unwrap_or((rest, ""));
    let opts: Vec<&str> = opts.split(',').filter(|o| !["", "ro", "rw"].contains(o)).chain(["ro"]).collect();
    format!("{dst}:{}", opts.join(","))
}

/// A relative path with no `..` or empty components.
pub fn clean(rel: &str) -> bool {
    !rel.split('/').any(|p| p == ".." || p.is_empty())
}

/// Relative paths a `./src:dst` volume may use.
pub fn relative(spec: &str) -> Result<Option<&str>> {
    let Some(rel) = spec.split(':').next().unwrap_or("").strip_prefix("./") else { return Ok(None) };
    if !clean(rel) {
        return Err(format!("volume '{spec}': bad relative path").into());
    }
    Ok(Some(rel))
}

/// Where the host writes container `name`'s rendered file `path`: tmpfs, a root-only part of it
/// for secrets.
pub fn host_path(secret: bool, name: &str, path: &str) -> String {
    format!("{}/{name}/{path}", if secret { SECRETS } else { FILES })
}

/// Adds a file for the host to write. The same file twice (one `./` path in two volumes) is
/// written once; two different files in one place, or a file where another has a directory, are
/// refused.
fn add_file(c: &mut Container, f: File) -> Result<()> {
    let under = |a: &str, b: &str| a.strip_prefix(b).is_some_and(|r| r.starts_with('/'));
    for g in c.files.iter().filter(|g| g.secret == f.secret) {
        if g.path == f.path && g.data == f.data {
            return Ok(());
        }
        if g.path == f.path || under(&g.path, &f.path) || under(&f.path, &g.path) {
            return Err(format!("{} and {} would be written to the same place", g.path, f.path).into());
        }
    }
    c.files.push(f);
    Ok(())
}

/// For a `./rel` spec (volume or env file): adds the uploaded file, or every file under the
/// directory, rendered, to `c`'s files; all of it is secret if any of it uses an encrypted value.
/// Returns its host path, whether it is secret and whether it is a directory; None for other specs.
fn repo_files(c: &mut Container, src: &Source, spec: &str, vars: &Value) -> Result<Option<(String, bool, bool)>> {
    let Some(rel) = relative(spec)? else { return Ok(None) };
    let (mut out, mut secret) = (vec![], false);
    for (path, text) in src.files.iter().filter(|(p, _)| *p == rel || p.starts_with(&format!("{rel}/"))) {
        let mut s = false;
        out.push(File { path: path.clone(), data: render(text, vars, &mut s).at(path)?, secret: false, exec: src.exec.contains(path) });
        secret |= s;
    }
    if out.is_empty() {
        return Err(format!("'{spec}': ./{rel} was not uploaded").into());
    }
    let dir = out.iter().any(|f| f.path != rel);
    for f in out {
        add_file(c, File { secret, ..f })?;
    }
    Ok(Some((host_path(secret, &c.name, rel), secret, dir)))
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('.') && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

/// The values of secrets.toml `text`; `host` aliases this host's section, with `host.hostname`, the
/// host's name (its folder's).
fn table(text: &str, host: &str) -> Result<Value> {
    let mut vars = serde_json::to_value(text.parse::<toml::Table>()?)?;
    vars["host"] = vars.get(host).cloned().unwrap_or_default();
    vars["host"]["hostname"] = host.into();
    Ok(vars)
}

/// Decrypts secrets.toml with the host's secrets key.
fn vars(secrets: &str, host: &str) -> Result<Value> {
    let key = std::fs::read_to_string(format!("{STATE}/secrets-key")).at(format!("{STATE}/secrets-key (it comes with sync, regenerate and rotate)"))?;
    let text = std::fs::read_to_string(secrets)?;
    crate::secrets::check(&text)?;
    table(&crate::secrets::decrypt(&text, key.trim())?, host)
}

/// Whether `{{ inner }}` names a secrets.toml value (section.key, any case), not other template
/// text such as Go's `{{ .Field }}`.
fn is_var(inner: &str) -> bool {
    inner.contains('.') && !inner.starts_with('.') && inner.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.')
}

/// The value of `section.key`, from [shared] or the host's own section; `x` refers to the encrypted
/// `enc_x` (unless there is a plain `x`), and using one marks the result as secret. An unknown
/// section or key is an error.
fn lookup(inner: &str, vars: &Value, secret: &mut bool) -> Result<String> {
    if ![Some("shared"), Some("host"), vars["host"]["hostname"].as_str()].contains(&inner.split('.').next()) {
        return Err(format!("{inner}: a host may use only [shared]'s values and its own section's").into());
    }
    let (path, last) = inner.rsplit_once('.').unwrap_or(("", inner));
    let section = path.split('.').fold(Some(vars), |v, k| v.and_then(|v| v.get(k)));
    let value = section.and_then(|s| {
        s.get(last).map(|v| (v, last.starts_with("enc_"))).or_else(|| Some((s.get(format!("enc_{last}"))?, true)))
    });
    match value {
        Some((Value::String(s), enc)) => {
            *secret |= enc;
            Ok(s.clone())
        }
        Some((v @ (Value::Number(_) | Value::Bool(_)), _)) => Ok(v.to_string()),
        _ => Err(format!("undefined variable {inner}").into()),
    }
}

/// Replaces `{{ section.key }}` with values from secrets.toml (see lookup). Other `{{ ... }}` text
/// is left alone.
fn render(text: &str, vars: &Value, secret: &mut bool) -> Result<String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let Some(len) = rest[start..].find("}}") else { break };
        let inner = rest[start + 2..start + len].trim();
        out.push_str(&rest[..start]);
        if is_var(inner) {
            out.push_str(&lookup(inner, vars, secret)?);
        } else {
            out.push_str(&rest[start..start + len + 2]);
        }
        rest = &rest[start + len + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Converts one declaration into a Container, and whether its flags hold secret values. Keys
/// infra does not know are podman flags.
fn container(src: &Source, vars: &Value) -> Result<(Container, bool)> {
    let name = src.name.as_str();
    // Names and paths become host paths written as root (see host::write_files).
    if !valid_name(name) || !src.files.keys().all(|p| clean(p)) {
        return Err(format!("{name}: bad container name or file path").into());
    }
    let table: toml::Table = toml::from_str(&src.toml)?;
    // Rootless unless `rootless = false`.
    let mut c = Container { name: name.into(), build: src.build.clone(), rootless: true, ..Default::default() };
    let (mut secret, mut env_secret) = (false, false);
    let mut r = |s: &str| render(s, vars, &mut secret);
    for (key, value) in &table {
        let mut list = || -> Result<Vec<String>> { strings(value, key)?.iter().map(|s| r(s)).collect() };
        match key.as_str() {
            "image" => c.image = r(value.as_str().ok_or("image: expected a string")?)?,
            "build" => {}
            "from" => {
                for (arg, image) in value.as_table().ok_or("from: expected a table of build arguments")? {
                    c.build_args.push(format!("{arg}={}", image.as_str().ok_or("from: expected image references")?));
                }
            }
            // The build's extra packages, as one build argument for its Containerfile.
            "packages" => c.build_args.push(format!("PACKAGES={}", list()?.join(" "))),
            "check-updates" => _ = value.as_bool().map(|_| "").or(value.as_str().filter(|s| *s == "digest")).ok_or("check-updates: expected true, false or \"digest\"")?,
            "rootless" => c.rootless = value.as_bool().ok_or("rootless: expected a bool")?,
            "file-owner" => c.file_owner = Some(value.as_integer().and_then(|i| u32::try_from(i).ok()).filter(|u| *u != u32::MAX).ok_or("file-owner: expected a uid")?),
            "after" => c.after = list()?,
            "cmd" => c.cmd = list()?,
            "login" => c.login = list()?,
            "pre" | "post" => {
                let cmds = value.as_array().ok_or(format!("{key}: expected an array of argv arrays"))?;
                let cmds = cmds.iter().map(|a| strings(a, key)?.iter().map(|s| r(s)).collect()).collect::<Result<_>>()?;
                if key == "pre" { c.pre = cmds } else { c.post = cmds }
            }
            "secret" => {
                for spec in strings(value, key)? {
                    let (var, dst) = spec.split_once(':').filter(|(v, _)| is_var(v)).ok_or(format!("secret '{spec}': expected section.name:/container/path"))?;
                    let data = lookup(var, vars, &mut false)?;
                    // Named by its whole container path: two secrets may share a file name.
                    let path = dst.strip_prefix('/').filter(|p| clean(p)).ok_or(format!("secret '{spec}': expected an absolute path"))?;
                    c.args.push(format!("--volume={}:{dst}:ro", host_path(true, name, path)));
                    add_file(&mut c, File { path: path.into(), data, secret: true, exec: false })?;
                }
            }
            "volume" => {
                for spec in list()? {
                    let (src_path, mut rest) = spec.split_once(':').map(|(s, r)| (s, r.to_string())).ok_or(format!("volume '{spec}': expected src:dst"))?;
                    // Repo files: rendered and written to tmpfs on every apply and boot.
                    let source = if let Some((path, _, dir)) = repo_files(&mut c, src, &spec, vars)? {
                        // A writable directory would let the container put symlinks where the host
                        // writes these files as root. (A bind-mounted file cannot be replaced.)
                        if dir {
                            rest = read_only(&rest);
                        }
                        path
                    } else if src_path.starts_with('/') {
                        src_path.to_string()
                    } else if valid_name(src_path) {
                        c.volumes.push(src_path.to_string());
                        format!("{VOLUMES}/{src_path}")
                    } else {
                        return Err(format!("volume '{spec}': use ./file, /host/path or a plain volume name").into());
                    };
                    c.args.push(format!("--volume={source}:{rest}"));
                }
            }
            // A `./` env file is rendered like a volume's file. Its values end up in podman's
            // container metadata, as with `env`.
            "env-file" => {
                for spec in list()? {
                    let source = match repo_files(&mut c, src, &spec, vars)? {
                        Some((path, s, _)) => {
                            env_secret |= s;
                            path
                        }
                        None => spec,
                    };
                    c.args.push(format!("--env-file={source}"));
                }
            }
            flag => {
                c.health |= flag == "health-cmd";
                match value {
                    toml::Value::Boolean(b) => c.args.push(if *b { format!("--{flag}") } else { format!("--{flag}=false") }),
                    toml::Value::Integer(i) => c.args.push(format!("--{flag}={i}")),
                    _ => c.args.extend(list()?.into_iter().map(|v| format!("--{flag}={v}"))),
                }
            }
        }
    }
    match (c.image.is_empty(), c.build.is_some()) {
        (true, true) => c.image = format!("localhost/{name}:latest"),
        (false, false) => {}
        _ => return Err(format!("{name}: set exactly one of image or build").into()),
    }
    if !c.build_args.is_empty() && c.build.is_none() {
        return Err(format!("{name}: from and packages need build").into());
    }
    Ok((c, secret || env_secret))
}

/// Renders every declaration; errors name the declaration they come from.
fn containers(m: &Manifest, vars: &Value) -> Result<Vec<(Container, bool)>> {
    let rendered: Vec<_> = m.sources.iter().map(|s| container(s, vars).at(&s.name)).collect::<Result<_>>()?;
    validate(&rendered.iter().map(|r| r.0.clone()).collect::<Vec<_>>())?;
    Ok(rendered)
}

/// host.toml's `[notify]`, rendered.
fn notify(m: &Manifest, vars: &Value) -> Result<Option<Notify>> {
    let Some(raw) = &m.notify else { return Ok(None) };
    let r = |k: &str, v: &str| render(v, vars, &mut false).at(format!("notify.{k}"));
    let email = |e: &Email| Ok::<_, crate::Error>(Email {
        smtp: r("email.smtp", &e.smtp)?,
        user: r("email.user", &e.user)?,
        password: r("email.password", &e.password)?,
        from: r("email.from", &e.from)?,
        to: r("email.to", &e.to)?,
    });
    let n = Notify { ntfy: raw.ntfy.as_deref().map(|u| r("ntfy", u)).transpose()?, email: raw.email.as_ref().map(email).transpose()? };
    if n.ntfy.is_none() && n.email.is_none() {
        return Err("notify: set ntfy, [notify.email] or both".into());
    }
    Ok(Some(n))
}

/// Host side: renders the declarations with the decrypted values of the secrets.toml at `secrets`.
pub fn render_all(m: &Manifest, secrets: &str) -> Result<Desired> {
    let vars = vars(secrets, &m.host)?;
    Ok(Desired { containers: containers(m, &vars)?.into_iter().map(|r| r.0).collect(), notify: notify(m, &vars)? })
}

/// Client side, before anything is uploaded: renders the declarations with the still encrypted
/// values of the host's portion of secrets.toml (`text`), which catches what the host would
/// refuse, such as undefined variables, without decrypting anything.
pub fn check(m: &Manifest, text: &str) -> Result<()> {
    let vars = table(text, &m.host)?;
    notify(m, &vars)?;
    for (c, secret) in containers(m, &vars)? {
        if secret {
            eprintln!("{} {}: secret values in flags/env end up in podman's container metadata; prefer `secret = [...]`", ui::yellow("warning:"), c.name);
        }
    }
    Ok(())
}

/// Checks names, dependencies and cycles; returns containers in start order.
pub fn validate(containers: &[Container]) -> Result<Vec<&Container>> {
    let by_name: BTreeMap<&str, &Container> = containers.iter().map(|c| (c.name.as_str(), c)).collect();
    if by_name.len() != containers.len() {
        return Err("duplicate container names".into());
    }
    if containers.iter().filter(|c| !c.login.is_empty()).count() > 1 {
        return Err("only one cnc container (with `login`) is allowed per host".into());
    }
    let mut order = vec![];
    let mut state = BTreeMap::new(); // 1 = visiting, 2 = done
    fn visit<'a>(c: &'a Container, all: &BTreeMap<&str, &'a Container>, state: &mut BTreeMap<String, u8>, order: &mut Vec<&'a Container>) -> Result<()> {
        match state.get(&c.name) {
            Some(2) => return Ok(()),
            Some(_) => return Err(format!("dependency cycle through {}", c.name).into()),
            None => {}
        }
        state.insert(c.name.clone(), 1);
        for d in &c.after {
            visit(all.get(d.as_str()).ok_or(format!("{}: unknown dependency {d}", c.name))?, all, state, order)?;
        }
        state.insert(c.name.clone(), 2);
        order.push(c);
        Ok(())
    }
    for c in containers {
        visit(c, &by_name, &mut state, &mut order)?;
    }
    Ok(order)
}
