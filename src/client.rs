// Client side: reads the repo and sends declarations, files and the encrypted secrets.toml to hosts.
use crate::spec::{relative, strings, Manifest, Source};
use crate::secrets;
use crate::net::{self, Request, Target};
use crate::{die, read_trimmed, resolve, ui, At, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn default_key_path() -> String {
    std::env::var("INFRA_KEY").unwrap_or_else(|_| format!("{}/.config/infra/key", std::env::var("HOME").unwrap_or_default()))
}

fn client_key() -> String {
    let path = default_key_path();
    read_trimmed(&path).unwrap_or_else(|| die(&format!("cannot read key {path} (create one with `infra keygen`)")))
}

/// A file next to the private key.
fn config_path(name: &str) -> PathBuf {
    Path::new(&default_key_path()).with_file_name(name)
}

/// What the client knows without the repo, next to the private key: HOSTS/<host> holds the host's
/// addresses, written by runs inside the repo from host.toml. Host keys need no such file: they
/// are derived from the client key (see host_keys).
const HOSTS: &str = "hosts";

fn hosts_path(host: &str) -> PathBuf {
    config_path(HOSTS).join(host)
}

/// RELAYS lists the iroh relays that hosts wait at and clients reach them through (see
/// net::relay_mode); without it, n0's public ones. Hosts get it with every sync, install and
/// regenerate, their cncs with sync.
const RELAYS: &str = "relays";

fn relays() -> String {
    std::fs::read_to_string(config_path(RELAYS)).unwrap_or_else(|_| "n0\n".into())
}

/// INSTALLING/<host> holds the install key of the host's latest `install` image: random, so no other
/// image (an older one, or what is left of one on a disk) has it. This client accepts it until the
/// first sync (or regenerate) gives the host its own key and removes the file.
const INSTALLING: &str = "installing";

fn installing_path(host: &str) -> PathBuf {
    config_path(INSTALLING).join(host)
}

/// The repo's addresses for a host when inside it (remembered for use outside the repo),
/// otherwise the remembered ones.
fn addresses(repo: Option<&Repo>, host: &str) -> Result<Vec<String>> {
    let known = read_trimmed(hosts_path(host)).map(|t| t.split_whitespace().map(String::from).collect::<Vec<_>>());
    match (repo.and_then(|r| r.host(host).ok()), known) {
        (Some(h), known) => {
            if known.as_ref() != Some(&h.address) {
                crate::host::write_private(hosts_path(host), format!("{}\n", h.address.join(" ")).as_bytes())?;
            }
            Ok(h.address)
        }
        (None, Some(known)) => Ok(known),
        (None, None) => Err(format!("{host}: unknown host; run this inside the infra repo").into()),
    }
}

pub fn known_hosts() -> Vec<String> {
    std::fs::read_dir(hosts_path("")).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()
}

/// The keys `host` (or with `boot` its initramfs) may hold: derived from our client key `key` and,
/// during a rotation, from key.old; and its install key (both) until its first sync (see INSTALLING).
fn host_keys(key: &str, host: &str, boot: bool) -> Result<Vec<String>> {
    let kind = if boot { "boot" } else { "host" };
    let mut keys = [Some(key.to_string()), rotation_key("old")].into_iter().flatten().map(|k| net::host_key(&k, host, kind)).collect::<Result<Vec<_>>>()?;
    keys.extend(read_trimmed(installing_path(host)).filter(|k| !k.is_empty()));
    Ok(keys)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub address: Vec<String>,
    pub listen_port: Option<u16>,
    pub arch: String,
    pub boot: String,
    #[serde(default)]
    pub cmdline: String,
    #[serde(default)]
    pub packages: Vec<String>,
    /// Static addresses on the first ethernet interface, "address/prefix [gateway]"; a static IPv4
    /// address replaces DHCP there.
    #[serde(default)]
    pub ip: Vec<String>,
    /// Name servers, instead of DHCP's.
    #[serde(default)]
    pub dns: Vec<String>,
    /// Kernel settings added to the root's /etc/sysctl.conf.
    #[serde(default)]
    pub sysctl: BTreeMap<String, toml::Value>,
    /// Where `watch` sends alerts (see notify.rs); rendered by the host, like declarations.
    pub notify: Option<crate::spec::Notify>,
}

/// The name of the declaration at `path` (<name>.cont.toml), if it is one.
pub fn declaration_name(path: &Path) -> Option<String> {
    Some(path.file_name()?.to_str()?.strip_suffix(".cont.toml")?.to_string())
}

pub struct Repo {
    pub root: PathBuf,
}

impl Repo {
    pub fn find() -> Option<Repo> {
        let start = std::env::var("INFRA_REPO").map(PathBuf::from).unwrap_or_else(|_| std::env::current_dir().unwrap());
        start.ancestors().find(|d| d.join("os/packages").exists()).map(|root| Repo { root: root.to_path_buf() })
    }

    pub fn hosts(&self) -> Vec<String> {
        std::fs::read_dir(&self.root).into_iter().flatten().flatten()
            .filter(|e| e.path().join("host.toml").exists())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    }

    /// <host>/host.toml, with what it includes (see with_includes).
    fn host(&self, name: &str) -> Result<HostConfig> {
        let path = self.root.join(name).join("host.toml");
        Ok(toml::Value::Table(with_includes(&path)?).try_into().at(path.display())?)
    }

    /// Container declarations for a host: every <name>.cont.toml under <host>/ (its other .toml
    /// files are host.toml and pieces declarations include). Shared ones are symlinks into shared/,
    /// followed so their `./` and build paths resolve there.
    fn declarations(&self, host: &str) -> Result<BTreeMap<String, PathBuf>> {
        let (dir, mut paths) = (self.root.join(host), vec![]);
        walk(&dir, &mut |p| {
            if declaration_name(p).is_some() {
                paths.push(p.to_path_buf());
            }
        })?;
        let mut found = BTreeMap::new();
        for p in paths {
            let name = declaration_name(&p).unwrap();
            if let Some(other) = found.insert(name.clone(), p.clone()) {
                return Err(format!("two declarations are named {name}: {} and {}", other.display(), p.display()).into());
            }
        }
        Ok(found)
    }
}

pub fn walk(dir: &Path, f: &mut dyn FnMut(&Path)) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        if p.is_dir() { walk(&p, f)? } else { f(&p) }
    }
    Ok(())
}

/// Adds a file to a bundle, what clients upload: entries of [path len: u16][path][mode: u16][size:
/// u64][data], big-endian, unpacked by host::unpack.
fn append(b: &mut Vec<u8>, path: &str, data: &[u8], mode: u32) {
    for part in [&(path.len() as u16).to_be_bytes()[..], path.as_bytes(), &(mode as u16).to_be_bytes(), &(data.len() as u64).to_be_bytes(), data] {
        b.extend_from_slice(part);
    }
}

/// The files under `base` (or `base` itself, if a file): path, contents and whether it is executable.
fn files(base: &Path) -> Result<Vec<(PathBuf, Vec<u8>, bool)>> {
    use std::os::unix::fs::PermissionsExt;
    let mut paths = vec![];
    if base.is_dir() { walk(base, &mut |p| paths.push(p.to_path_buf()))? } else { paths.push(base.to_path_buf()) }
    paths.into_iter().map(|p| {
        let data = std::fs::read(&p).at(p.display())?;
        let exec = std::fs::metadata(&p)?.permissions().mode() & 0o111 != 0;
        Ok((p, data, exec))
    }).collect()
}

fn append_dir(b: &mut Vec<u8>, prefix: &str, dir: &Path, mut digest: Option<&mut ring::digest::Context>) -> Result<()> {
    for (f, data, exec) in files(dir)? {
        if !std::fs::symlink_metadata(&f)?.is_file() {
            return Err(format!("{}: only regular files are allowed in build contexts", f.display()).into());
        }
        let rel = f.strip_prefix(dir).unwrap().to_string_lossy().into_owned();
        let mode: u32 = if exec { 0o755 } else { 0o644 };
        if let Some(digest) = digest.as_mut() {
            for part in [rel.as_bytes(), &[0], &mode.to_be_bytes(), &(data.len() as u64).to_be_bytes(), &data] {
                digest.update(part);
            }
        }
        append(b, &Path::new(prefix).join(&rel).to_string_lossy(), &data, mode);
    }
    Ok(())
}

/// A declaration's or host.toml's table. `include = "file"` (or a list; relative to the including
/// file) takes the keys of shared pieces first, as if written in the including file (a
/// declaration's `./` and build paths are relative to it too); its own keys, and later includes'
/// keys, replace earlier ones, except lists (`volume`, `packages`, ...), which add up. Command
/// lines (`cmd`, `entrypoint`, `login`) are replaced too.
pub fn with_includes(path: &Path) -> Result<toml::Table> {
    let mut own = read_toml(path)?;
    let mut table = toml::Table::new();
    for f in own.remove("include").map(|v| strings(&v, "include")).transpose()?.unwrap_or_default() {
        let p = path.parent().unwrap().join(f);
        let t = read_toml(&p)?;
        if t.contains_key("include") {
            return Err(format!("{}: an included file cannot include others", p.display()).into());
        }
        merge(&mut table, t);
    }
    merge(&mut table, own);
    Ok(table)
}

fn merge(table: &mut toml::Table, keys: toml::Table) {
    use toml::Value::{Array, String};
    for (k, v) in keys {
        match (table.get_mut(&k), v) {
            (Some(old @ (Array(_) | String(_))), v @ (Array(_) | String(_))) if (old.is_array() || v.is_array()) && !["cmd", "entrypoint", "login"].contains(&k.as_str()) => {
                let list = |v: toml::Value| if let Array(a) = v { a } else { vec![v] };
                *old = Array([list(old.clone()), list(v)].concat());
            }
            (_, v) => _ = table.insert(k, v),
        }
    }
}

pub fn read_toml(path: &Path) -> Result<toml::Table> {
    std::fs::read_to_string(path)?.parse().at(path.display())
}

/// Reads one declaration with the `./` files it uses (volumes, env files) and hashes its build
/// context (with the `from` images), if any.
fn source(name: &str, path: &Path) -> Result<(Source, Option<Vec<u8>>)> {
    let dir = path.parent().unwrap();
    let mut src = Source { name: name.into(), table: with_includes(path)?, ..Default::default() };
    for key in ["volume", "env-file"] {
        for spec in src.table.get(key).map(|v| strings(v, key)).transpose()?.unwrap_or_default() {
            let Some(rel) = relative(&spec)? else { continue };
            for (f, data, exec) in files(&dir.join(rel))? {
                let text = String::from_utf8(data).at(f.display())?;
                let rel = f.strip_prefix(dir).unwrap().to_string_lossy().into_owned();
                if exec {
                    src.exec.insert(rel.clone());
                }
                src.files.insert(rel, text);
            }
        }
    }
    let Some(build) = src.table.get("build") else { return Ok((src, None)) };
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut ctx = vec![];
    for d in strings(build, "build")? {
        append_dir(&mut ctx, "", &dir.join(d), Some(&mut digest))?;
    }
    if let Some(from) = src.table.get("from") {
        digest.update(&serde_json::to_vec(from)?);
    }
    src.build = Some(net::hex(digest.finish().as_ref()));
    Ok((src, Some(ctx)))
}

/// The apply bundle: manifest.json, the still-encrypted secrets.toml and one <name>.ctx build
/// context per built image. The host renders everything itself.
fn bundle(repo: &Repo, host: &str, contexts_for: &[String]) -> Result<Vec<u8>> {
    let mut b = vec![];
    let mut sources = vec![];
    for (name, path) in repo.declarations(host)? {
        let (src, ctx) = source(&name, &path).at(&name)?;
        if let Some(ctx) = ctx.filter(|_| contexts_for.is_empty() || contexts_for.contains(&name)) {
            append(&mut b, &format!("{name}.ctx"), &ctx, 0o644);
        }
        sources.push(src);
    }
    let manifest = Manifest { host: host.into(), sources, notify: repo.host(host)?.notify };
    let text = std::fs::read_to_string(repo.root.join("secrets.toml"))?;
    secrets::check(&text)?;
    let portion = secrets::portion(&text, host)?;
    crate::spec::check(&manifest, &portion)?;
    append(&mut b, "manifest.json", &serde_json::to_vec(&manifest)?, 0o644);
    append(&mut b, "secrets.toml", portion.as_bytes(), 0o600);
    Ok(b)
}

/// The ELF machine and podman platform of a host.toml `arch`.
fn arch_info(arch: &str) -> Result<(u8, &'static str)> {
    match arch {
        "x86_64" => Ok((0x3e, "linux/amd64")),
        "aarch64" => Ok((0xb7, "linux/arm64")),
        a => Err(format!("unknown arch {a}").into()),
    }
}

/// Reads an infra binary given with `--infra-bin` and checks it is an ELF for `arch` (`copy-bin`,
/// which needs no repo, leaves that check to the host).
fn infra_bin(path: Option<&str>, arch: &str) -> Result<Option<Vec<u8>>> {
    let Some(path) = path else { return Ok(None) };
    let bin = std::fs::read(path).at(path)?;
    let (machine, _) = arch_info(arch)?;
    if !bin.starts_with(b"\x7fELF") || bin.get(18) != Some(&machine) {
        return Err(format!("{path} is not an {arch} executable").into());
    }
    Ok(Some(bin))
}

/// A rotation's other client key next to ours: `key.next` (the new one) or `key.old` (retired).
fn rotation_path(suffix: &str) -> String {
    format!("{}.{suffix}", default_key_path())
}

fn rotation_key(suffix: &str) -> Option<String> {
    read_trimmed(rotation_path(suffix))
}

/// The keys a host gets with sync, regenerate and rotate: the client keys it trusts (ours, and
/// key.next during a rotation), the relays (see RELAYS), the keys derived from ours, and the LUKS keys the disk must open
/// with (ours), gets (key.next) or loses (key.old); see the host's `boot luks`. An `install` image
/// gets only the first three, with its install key as identity and boot key: the image is
/// worthless once `sync` has replaced both (and restaged a remote-unlock initramfs).
fn key_files(b: &mut Vec<u8>, host: &str, install: Option<&str>) -> Result<()> {
    let key = client_key();
    let next = rotation_key("next");
    let clients = [Some(&key), next.as_ref()].into_iter().flatten().map(|k| net::client_line(k).map(|p| p + "\n")).collect::<Result<String>>()?;
    append(b, "clients", clients.as_bytes(), 0o644);
    append(b, RELAYS, relays().as_bytes(), 0o644);
    for (file, kind) in [("identity", "host"), ("boot-identity", "boot")] {
        let k = match install {
            Some(k) => k.to_string(),
            None => net::host_key(&key, host, kind)?,
        };
        append(b, file, k.as_bytes(), 0o600);
    }
    if install.is_some() {
        return Ok(());
    }
    append(b, "secrets-key", net::secrets_key(&key)?.as_bytes(), 0o600);
    let mut ops = String::new();
    for (op, k) in [("key", Some(key)), ("add", next), ("remove", rotation_key("old"))] {
        if let Some(k) = k {
            ops += &format!("{op} {}\n", net::luks_key(&k, host)?);
        }
    }
    append(b, "luks", ops.as_bytes(), 0o600);
    Ok(())
}

/// os/builder.toml's pinned Alpine image (see os/mkimage), and the release it is (hosts run it too).
fn builder(repo: &Repo) -> Result<(String, String)> {
    let path = repo.root.join("os/builder.toml");
    let table: toml::Table = std::fs::read_to_string(&path)?.parse()?;
    let image = table.get("image").and_then(|v| v.as_str()).unwrap_or_default();
    let release = image.split_once(":").and_then(|(_, t)| t.split_once('@'))
        .filter(|(t, _)| t.split('.').count() == 2 && t.split('.').all(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())));
    match release {
        Some((release, _)) => Ok((image.to_string(), release.to_string())),
        None => Err(format!("{}: expected image = \"docker.io/library/alpine:<major>.<minor>@sha256:...\" (run `infra update builder`)", path.display()).into()),
    }
}

/// The OS bundle used by `regenerate` and `install`: os/, generated settings and the host's keys
/// (key_files; an image's are its `install` key). Without `bin`, the host copies its own running
/// infra into the new root.
fn os_bundle(repo: &Repo, host: &str, bin: Option<Vec<u8>>, install: Option<&str>) -> Result<Vec<u8>> {
    let h = repo.host(host)?;
    let mut b = vec![];
    append_dir(&mut b, "os", &repo.root.join("os"), None)?;
    key_files(&mut b, host, install)?;
    let port = h.listen_port.unwrap_or(net::PORT);
    let ip = h.ip.iter().map(|e| match e.split_whitespace().collect::<Vec<_>>()[..] {
        [a, g] if a.contains('/') => Ok(format!("{a},{g}")),
        [a] if a.contains('/') => Ok(format!("{a},")),
        _ => Err(format!("{host}/host.toml: ip '{e}': expected \"address/prefix [gateway]\"")),
    }).collect::<std::result::Result<Vec<_>, _>>()?;
    let (_, release) = builder(repo)?;
    let env = format!("HOST='{host}'\nARCH='{}'\nBOOT='{}'\nRELEASE='v{release}'\nPACKAGES='{}'\nCMDLINE='{}'\nPORT='{port}'\nIP='{}'\nDNS='{}'\n",
        h.arch, h.boot, h.packages.join(" "), h.cmdline, ip.join(" "), h.dns.join(" "));
    append(&mut b, "host.env", env.as_bytes(), 0o644);
    let mut sysctl = String::new();
    for (k, v) in &h.sysctl {
        let v = v.as_str().map(String::from).or(v.as_integer().map(|i| i.to_string())).filter(|v| !v.contains('\n'));
        match v {
            Some(v) if k.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c)) => sysctl += &format!("{k} = {v}\n"),
            _ => return Err(format!("{host}/host.toml: sysctl {k}: expected a name and a string or integer").into()),
        }
    }
    append(&mut b, "sysctl.conf", sysctl.as_bytes(), 0o644);
    if let Some(bin) = bin {
        append(&mut b, "infra", &bin, 0o755);
    }
    Ok(b)
}

/// `host`, or with `boot` its initramfs (infra.key=remote or tpm), for client key `key`.
fn target(repo: Option<&Repo>, host: &str, key: &str, boot: bool) -> Result<Target> {
    let keys = host_keys(key, host, boot)?;
    // Before install's first sync, the host and its initramfs hold the same (install) key.
    let initramfs = if boot { vec![] } else { host_keys(key, host, true)?.into_iter().filter(|k| !keys.contains(k)).collect() };
    Ok(Target { addresses: addresses(repo, host)?, keys, boot: initramfs, relays: relays() })
}

fn remote(repo: Option<&Repo>, host: &str, argv: Vec<String>, input: Option<Vec<u8>>, tty: bool) -> Result<i32> {
    let mut env = vec![];
    if ui::enabled() {
        env.push(("INFRA_COLOR".into(), "1".into()));
    }
    if tty {
        env.push(("TERM".into(), std::env::var("TERM").unwrap_or("xterm-256color".into())));
    }
    let req = Request { argv, tty: if tty { Some(net::terminal_size().unwrap_or((24, 80))) } else { None }, env };
    let key = client_key();
    net::exec(&target(repo, host, &key, false)?, &key, req, input)
}

fn local(args: &[&str]) -> Vec<String> {
    ["infra", "local"].iter().chain(args).map(|s| s.to_string()).collect()
}

pub fn run(repo: Option<&Repo>, host: &str, cmd: &str, args: &[String]) -> Result<i32> {
    let mut args = args.to_vec();
    let bin_path = args.iter().position(|a| a == "--infra-bin").map(|i| {
        args.remove(i);
        if i < args.len() { args.remove(i) } else { die("--infra-bin needs a path") }
    });
    let repo_ = || repo.ok_or_else(|| crate::Error::from(format!("`{cmd}` reads the repo: run it inside the infra repo (or set INFRA_REPO)")));
    let bin = || infra_bin(bin_path.as_deref(), &repo_()?.host(host)?.arch);
    let args = &args[..];
    let (flags, words): (Vec<&str>, Vec<&str>) = {
        let end = args.iter().position(|a| a == "--").unwrap_or(args.len());
        args[..end].iter().map(String::as_str).partition(|a| a.starts_with('-'))
    };
    // Names of applied containers go to the host as typed, which resolves prefixes itself.
    let names: Vec<String> = words.iter().map(|w| w.to_string()).collect();
    let need = |n: &Vec<String>| if n.is_empty() { die(&format!("{cmd} needs at least one container name")) };
    let none = Some(vec![]);
    match cmd {
        "status" | "prune" | "reboot" | "pull" | "start" | "stop" | "restart" | "reset" | "notify" => {
            if matches!(cmd, "start" | "stop" | "restart" | "reset") {
                need(&names);
            }
            remote(repo, host, [local(&[cmd]), names].concat(), none, false)
        }
        "plan" | "apply" | "build" => {
            let r = repo_()?;
            let all: Vec<String> = r.declarations(host)?.into_keys().collect();
            let all: Vec<&str> = all.iter().map(String::as_str).collect();
            let n: Vec<String> = words.iter().map(|w| resolve("container", w, &all).to_string()).collect();
            if cmd == "build" {
                need(&n);
            }
            let input = bundle(r, host, &n)?;
            let mut argv = local(&[if cmd == "plan" { "plan" } else { "apply" }]);
            if cmd == "build" {
                argv.push("--build".into());
            }
            argv.extend(n);
            remote(repo, host, argv, Some(input), false)
        }
        "attach" | "logs" => {
            let [name] = words.as_slice() else { die(&format!("{cmd} needs exactly one container name")) };
            let attach = cmd == "attach";
            let mut argv = local(&[cmd, name]);
            if !attach {
                argv.extend(flags.iter().map(|f| f.to_string()));
            }
            remote(repo, host, argv, (!attach).then(Vec::new), attach)
        }
        "exec" => {
            let dash = args.iter().position(|a| a == "--");
            let mut argv: Vec<String> = dash.map(|i| args[i + 1..].to_vec()).unwrap_or_default();
            let tty = flags.contains(&"-t") || argv.is_empty();
            if argv.is_empty() {
                argv = vec!["/bin/sh".into(), "-l".into()];
            }
            let argv = match words.as_slice() {
                [] => argv,
                [c] => [local(&["exec", c]), if tty { vec!["-t".into()] } else { vec![] }, vec!["--".into()], argv].concat(),
                _ => die("exec takes at most one container"),
            };
            remote(repo, host, argv, None, tty)
        }
        "cnc" => match words.as_slice() {
            [] => remote(repo, host, local(&["cnc"]), None, true),
            ["reset"] => {
                let cnc = cnc_name(repo_()?, host)?;
                let input = bundle(repo_()?, host, std::slice::from_ref(&cnc))?;
                remote(repo, host, local(&["apply", "--build", "--no-cache", "--recreate", &cnc]), Some(input), false)
            }
            _ => die("usage: infra <host> cnc [reset]"),
        },
        "copy-bin" => {
            let [path] = words.as_slice() else { die("usage: infra <host> copy-bin <path>") };
            remote(repo, host, local(&["copy-bin"]), Some(std::fs::read(path).at(path)?), false)
        }
        "regenerate" => {
            let code = remote(repo, host, local(&["regenerate"]), Some(os_bundle(repo_()?, host, bin()?, None)?), false)?;
            installed(host, code)
        }
        "install" => {
            let arch = repo_()?.host(host)?.arch;
            let own = (std::env::consts::ARCH == arch).then(|| std::fs::read("/proc/self/exe")).transpose()?;
            let bin = bin()?.or(own).ok_or(format!("{host} is {arch}: pass --infra-bin <{arch} infra binary>"))?;
            install(repo_()?, host, bin)
        }
        "sync" => rekey(repo, host, true),
        "unlock" => unlock(repo, host),
        "recovery-key" => {
            println!("{}", net::luks_key(&client_key(), host)?);
            Ok(0)
        }
        _ => unreachable!(),
    }
}

fn cnc_name(repo: &Repo, host: &str) -> Result<String> {
    for (name, path) in repo.declarations(host)? {
        if with_includes(&path)?.contains_key("login") {
            return Ok(name);
        }
    }
    Err(format!("{host} has no cnc container (a declaration with `login`)").into())
}

/// Hands the host's LUKS key to its initramfs (infra.key=remote), which runs infra with its boot key.
fn unlock(repo: Option<&Repo>, host: &str) -> Result<i32> {
    let key = client_key();
    let luks = net::luks_key(&key, host)?;
    net::exec(&target(repo, host, &key, true)?, &key, Request::plain(&["/usr/lib/infra/unlock"]), Some(luks.into_bytes()))
}

/// Sends the host its keys (key_files), which it applies in place with `local rekey`. With `sync`,
/// also this client's key and host addresses for its cnc (/data/infra/config, mounted as
/// ~/.config/infra), where host addresses are merged, never deleted.
fn rekey(repo: Option<&Repo>, host: &str, sync: bool) -> Result<i32> {
    let mut b = vec![];
    key_files(&mut b, host, None)?;
    if sync {
        // Every repo host's addresses as its host.toml has them now, not as last remembered.
        for h in repo.iter().flat_map(|r| r.hosts()) {
            addresses(repo, &h)?;
        }
        let read = |p: &str| std::fs::read(p).at(p);
        append(&mut b, "config/key", &read(&default_key_path())?, 0o600);
        append(&mut b, &format!("config/{RELAYS}"), relays().as_bytes(), 0o600);
        for h in known_hosts() {
            append(&mut b, &format!("config/{HOSTS}/{h}"), &read(&hosts_path(&h).to_string_lossy())?, 0o600);
        }
    }
    let code = remote(repo, host, local(&["rekey"]), Some(b), false)?;
    if sync && code == 0 {
        println!("{} sent the client key and {} host addresses", ui::green("✔"), known_hosts().len());
    }
    installed(host, code)
}

/// After a sync or regenerate that exited with `code`: once it worked, the host has its own key, and
/// its install key is no longer accepted.
fn installed(host: &str, code: i32) -> Result<i32> {
    if code == 0 {
        let _ = std::fs::remove_file(installing_path(host));
    }
    Ok(code)
}

/// `infra secrets`: edits secrets.toml decrypted in $EDITOR (see edit); the result is encrypted.
/// For scripts and agents, which should not read secrets: `encrypt` encrypts the plain `enc_*`
/// values of a secrets.toml edited directly, and `set section.enc_x` sets one from stdin.
pub fn secrets(repo: &Repo, args: &[String]) -> Result<i32> {
    let path = repo.root.join("secrets.toml");
    let key = net::secrets_key(&client_key())?;
    let old = std::fs::read_to_string(&path).unwrap_or_default();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => {}
        ["encrypt"] => {
            std::fs::write(&path, secrets::encrypt(&old, &old, &key)?)?;
            return Ok(0);
        }
        ["set", var] => {
            let tty = unsafe { libc::isatty(0) } == 1;
            let _quiet = tty.then(|| {
                eprint!("{var} (not shown): ");
                net::RawMode::no_echo()
            });
            let mut value = String::new();
            std::io::stdin().read_line(&mut value)?;
            if tty {
                eprintln!();
            }
            std::fs::write(&path, secrets::set(&old, var, value.trim_end_matches(['\n', '\r']), &key)?)?;
            return Ok(0);
        }
        _ => die("usage: infra secrets [encrypt | set <section.enc_name> (value on stdin)]"),
    }
    let plain = secrets::decrypt(&old, &key)?;
    edit(&plain, |text| {
        text.parse::<toml::Table>()?;
        std::fs::write(&path, secrets::encrypt(text, &old, &key)?)?;
        Ok(())
    })?;
    Ok(0)
}

/// Edits `text` in $VISUAL or $EDITOR until `save` takes the result (or it is left unchanged). The
/// file lives in tmpfs (/dev/shm), only for the editor's run; the editor's own copies (swap, undo,
/// backup files) are its config's business, as with `pass` (see the cnc's vimrc and nvim opts.lua).
fn edit(text: &str, mut save: impl FnMut(&str) -> Result<()>) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::process::CommandExt;
    let editor = std::env::var("VISUAL").or(std::env::var("EDITOR")).unwrap_or("vi".into());
    let dir = format!("/dev/shm/infra-secrets-{}", std::process::id());
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let file = format!("{dir}/secrets.toml");
    // Ctrl-C, a hangup (the terminal is gone) and SIGTERM end only the editor, so that this process
    // always removes the file.
    const SIGNALS: [i32; 3] = [libc::SIGINT, libc::SIGHUP, libc::SIGTERM];
    SIGNALS.iter().for_each(|&s| unsafe { _ = libc::signal(s, libc::SIG_IGN) });
    let r = (|| -> Result<()> {
        crate::host::write_private(&file, text.as_bytes())?;
        loop {
            let mut cmd = std::process::Command::new("sh");
            cmd.args(["-c", &format!("{editor} \"$@\""), "sh"]);
            unsafe { cmd.pre_exec(|| { SIGNALS.iter().for_each(|&s| _ = libc::signal(s, libc::SIG_DFL)); Ok(()) }) };
            if !cmd.arg(&file).status()?.success() {
                return Err(format!("{editor} failed; nothing saved").into());
            }
            let new = std::fs::read_to_string(&file)?;
            if new == text {
                return Ok(println!("unchanged"));
            }
            match save(&new) {
                Ok(()) => return Ok(println!("{} saved and encrypted", ui::green("✔"))),
                Err(e) => eprint!("{} {e}\nEnter edits it again, q discards your changes: ", ui::red("error:")),
            }
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            if answer.trim() == "q" {
                return Ok(());
            }
        }
    })();
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// `infra rotate` (in the repo): replaces the client key and every key derived from it on all
/// known hosts and their cncs, without regenerating or rebooting (each host applies its part with
/// `local rekey`):
/// 1. key.next is made, and every host trusts it too (keyed disks also open with its LUKS key).
/// 2. It becomes key (the old one key.old), the repo's secrets.toml is re-encrypted, and every host
///    gets the keys derived from it (and re-encrypts its copy of secrets.toml), trusts only it, and
///    its cnc gets it (`sync`).
/// 3. key.old is deleted.
/// It stops at the first host that fails; running it again carries on from there.
pub fn rotate(repo: &Repo) -> Result<i32> {
    let key = default_key_path();
    let (next, old) = (rotation_path("next"), rotation_path("old"));
    let step = |sync_too: bool| -> Result<bool> {
        for host in known_hosts() {
            println!("{}", ui::bold(&format!("━━ {host}")));
            if rekey(None, &host, sync_too)? != 0 {
                return Ok(false);
            }
        }
        Ok(true)
    };
    if rotation_key("old").is_none() {
        if rotation_key("next").is_none() {
            let (k, public) = net::keygen();
            crate::host::write_private(&next, format!("{k}\n").as_bytes())?;
            println!("{} new client key {public} in {next}", ui::green("✔"));
        }
        if !step(false)? {
            return Ok(1);
        }
        std::fs::rename(&key, &old)?;
        std::fs::rename(&next, &key)?;
    }
    let path = repo.root.join("secrets.toml");
    let from = net::secrets_key(&rotation_key("old").ok_or(format!("{old} is missing"))?)?;
    std::fs::write(&path, secrets::rekey(&std::fs::read_to_string(&path)?, &from, &net::secrets_key(&client_key())?)?)?;
    println!("{} re-encrypted {} (commit it)", ui::green("✔"), path.display());
    if !step(true)? {
        return Ok(1);
    }
    std::fs::remove_file(&old)?;
    println!("{} every host and cnc has the new key; {old} deleted. Copy it to other clients.", ui::green("✔"));
    Ok(0)
}

fn install(repo: &Repo, host: &str, bin: Vec<u8>) -> Result<i32> {
    let h = repo.host(host)?;
    let (image, _) = builder(repo)?;
    let (install_key, _) = net::keygen();
    let work = repo.root.join("out").join(host);
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(work.join("src"))?;
    // Images hold the host key: out/ never goes into git.
    std::fs::write(repo.root.join("out/.gitignore"), "*\n")?;
    crate::host::unpack(&os_bundle(repo, host, Some(bin), Some(&install_key))?[..], &work.join("src").to_string_lossy(), false, None)?;
    let (_, platform) = arch_info(&h.arch)?;
    let status = std::process::Command::new("podman")
        .args(["run", "--rm", "--platform", platform, "--security-opt", "label=disable"])
        .arg(format!("--volume={}:/work", work.display()))
        .arg(image)
        .args(["sh", "/work/src/os/mkimage", "/work"])
        .status()?;
    // Only disk.img stays: the rest holds the host's keys (mkimage removes boot/ and root/).
    let _ = std::fs::remove_dir_all(work.join("src"));
    if !status.success() {
        return Ok(1);
    }
    addresses(Some(repo), host)?;
    crate::host::write_private(installing_path(host), format!("{install_key}\n").as_bytes())?;
    println!("{} {}", ui::green("✔ built"), work.join("disk.img").display());
    println!("  its install key is new (older images of {host} no longer work) and accepted by this client only until the first {}", ui::bold(&format!("infra {host} sync")));
    Ok(0)
}
