// Host side: `infra daemon` and the `infra local ...` operations it runs for clients.
use crate::net::{self, hex};
use crate::spec::{host_path, render_all, Container, Desired, Manifest};
use crate::{die, ui, Result, STATE};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

pub const VOLUMES: &str = "/data/volumes";
pub const FILES: &str = "/run/infra/files";
pub const SECRETS: &str = "/run/infra/secrets";
const DESIRED: &str = "/run/infra/desired.json";
/// A file per container stopped with `stop`, which `watch` leaves alone.
const STOPPED: &str = "/run/infra/stopped";
/// Made by `stop-all` at shutdown: `watch` starts nothing any more.
const STOPPING: &str = "/run/infra/stopping";
const BUILD: &str = "/data/containers/build";
const ROOTLESS: u32 = 990;

fn podman(rootless: bool) -> Command {
    let mut cmd = Command::new("podman");
    if rootless {
        cmd.env("HOME", "/home/infra").env("USER", "infra").env("XDG_RUNTIME_DIR", format!("/run/user/{ROOTLESS}")).current_dir("/");
        cmd.env("CONTAINERS_STORAGE_CONF", "/etc/containers/storage-rootless.conf");
        // Join the delegated cgroup while still root, then drop privileges. Also while root: raise
        // the open file limit (BusyBox init leaves the kernel's 4096) to systemd's, which rootless
        // containers cannot exceed; rootful podman raises its own.
        unsafe {
            cmd.pre_exec(|| {
                let _ = std::fs::write("/sys/fs/cgroup/rootless/podman/cgroup.procs", b"0");
                let files = libc::rlimit { rlim_cur: 524288, rlim_max: 524288 };
                libc::setrlimit(libc::RLIMIT_NOFILE, &files);
                if libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(ROOTLESS) != 0 || libc::setuid(ROOTLESS) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    cmd
}

fn run(cmd: &mut Command) -> Result<()> {
    let status = cmd.status().map_err(|e| format!("{:?}: {e}", cmd.get_program()))?;
    if !status.success() {
        return Err(format!("{} {} failed ({status})", cmd.get_program().to_string_lossy(), cmd.get_args().next().unwrap_or_default().to_string_lossy()).into());
    }
    Ok(())
}

fn output(cmd: &mut Command) -> Result<String> {
    let out = cmd.stderr(Stdio::piped()).output()?;
    if !out.status.success() {
        // Keep the actual error, not podman's warnings around it.
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(err.lines().filter(|l| !l.contains("level=warning")).collect::<Vec<_>>().join("\n").into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Writes a file only root (or this user) can read, by rename; missing directories are made 0700.
pub fn write_private(path: impl AsRef<std::path::Path>, data: &[u8]) -> Result<()> {
    let path = path.as_ref();
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    std::io::Write::write_all(&mut f, data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// The last applied declarations (no secret values) and the still encrypted secrets.toml.
/// Both are rendered again into tmpfs at every boot, so nothing decrypted rests on disk.
fn save_manifest(m: &Manifest, secrets: &str) -> Result<()> {
    write_private(&format!("{STATE}/secrets.toml"), &std::fs::read(secrets)?)?;
    write_private(&format!("{STATE}/applied.json"), &serde_json::to_vec(m)?)
}

fn load_manifest() -> Result<Manifest> {
    std::fs::read(format!("{STATE}/applied.json")).map_or(Ok(Manifest::default()), |d| Ok(serde_json::from_slice(&d)?))
}

/// The containers this host should run, rendered from the stored declarations. Rendering runs
/// decryption, so apply and boot keep the result in tmpfs (next to the secrets it holds) for the
/// commands in between.
fn desired() -> Result<Desired> {
    if let Some(d) = std::fs::read(DESIRED).ok().and_then(|d| serde_json::from_slice(&d).ok()) {
        return Ok(d);
    }
    let m = load_manifest()?;
    if m.sources.is_empty() && m.notify.is_none() {
        return Ok(Desired::default());
    }
    render_all(&m, &format!("{STATE}/secrets.toml"))
}

/// Caches rendered declarations; only apply and boot write it, with the lock held.
fn store_desired(d: &Desired) -> Result<()> {
    write_private(DESIRED, &serde_json::to_vec(d)?)
}

/// Hash of everything that defines a container. Only root and the rootless user can read labels,
/// and both can read the secrets themselves, so it needs no key.
fn revision(c: &Container, image_id: &str) -> Result<String> {
    Ok(hex(&net::sha256(&[&serde_json::to_vec(c)?, image_id.as_bytes()])[..16]))
}

fn each_store(f: impl FnMut(bool) -> Result<()>) -> Result<()> {
    [false, true].into_iter().try_for_each(f)
}

struct Existing {
    revision: String,
    state: String,
    status: String,
    image: String,
}

/// Managed containers by name and store (rootless or not); one name can be in both.
fn existing() -> Result<BTreeMap<(String, bool), Existing>> {
    let mut found = BTreeMap::new();
    each_store(|rootless| {
        let out = output(podman(rootless).args(["ps", "-a", "--format", "json", "--filter", "label=infra.managed=1"]))?;
        let list: Vec<serde_json::Value> = serde_json::from_str(if out.is_empty() { "[]" } else { &out })?;
        for c in list {
            let s = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
            found.insert((s(&c["Names"][0]), rootless), Existing {
                revision: s(&c["Labels"]["infra.revision"]),
                state: s(&c["State"]),
                status: s(&c["Status"]),
                image: s(&c["Image"]),
            });
        }
        Ok(())
    })?;
    Ok(found)
}

fn try_lock() -> Option<std::fs::File> {
    std::fs::create_dir_all("/run/infra").ok();
    let f = std::fs::File::create("/run/infra/lock").ok()?;
    f.try_lock().ok().map(|_| f)
}

/// Waits up to a minute for a running operation, such as a `watch` round, to finish.
fn lock() -> std::fs::File {
    for i in 0..60 {
        if let Some(f) = try_lock() {
            return f;
        }
        if i == 0 {
            eprintln!("{} waiting for another infra operation on this host", ui::dim("…"));
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    die("another infra operation is running on this host")
}

fn write_files(c: &Container) -> Result<()> {
    for f in &c.files {
        let root = if f.secret { SECRETS } else { FILES };
        let path = std::path::PathBuf::from(host_path(f.secret, &c.name, &f.path));
        let mut mode = if f.secret { 0o600 } else { 0o644 };
        if f.exec {
            mode |= if f.secret { 0o100 } else { 0o111 };
        }
        let owner = c.file_owner.unwrap_or(if c.rootless { ROOTLESS } else { 0 });
        // The owner too: a container that became rootful must not leave its files to the rootless user.
        if std::fs::read(&path).is_ok_and(|d| d == f.data.as_bytes()) && std::fs::metadata(&path).is_ok_and(|m| m.permissions().mode() & 0o777 == mode && m.uid() == owner) {
            continue;
        }
        // Only the files belong to the container's owner. The directories are root's, so nobody
        // else can put a symlink in them that would make root write elsewhere.
        let mut dir = path.parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        // 0711 for secrets: the owner reaches its file by name (all a bind mount needs), but cannot list.
        let dir_mode = if f.secret { 0o711 } else { 0o755 };
        while dir.starts_with(root) && dir != std::path::Path::new(root) {
            std::os::unix::fs::lchown(&dir, Some(0), Some(0))?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(dir_mode))?;
            dir.pop();
        }
        // Overwrite in place: bind mounts of unchanged running containers keep working.
        // Mode and owner before the data: an existing file may have been readable by more.
        let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).custom_flags(libc::O_NOFOLLOW).open(&path)?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        std::os::unix::fs::fchown(&file, Some(owner), Some(owner))?;
        std::io::Write::write_all(&mut file, f.data.as_bytes())?;
    }
    Ok(())
}

/// Creates missing volume directories; never touches existing data.
fn ensure_volumes(c: &Container) -> Result<()> {
    for v in &c.volumes {
        let path = format!("{VOLUMES}/{v}");
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(format!("{path} exists but is not a directory").into()),
            Err(_) => {
                std::fs::create_dir(&path)?;
                if c.rootless {
                    std::os::unix::fs::chown(&path, Some(ROOTLESS), Some(ROOTLESS))?;
                }
            }
        }
    }
    Ok(())
}

fn hooks(cmds: &[Vec<String>]) -> Result<()> {
    for argv in cmds {
        run(Command::new(&argv[0]).args(&argv[1..]).stdin(Stdio::null()))?;
    }
    Ok(())
}

/// Runs `pre`, creates the container when given its revision, starts it and runs `post`. `pre`
/// comes before create too: it may make host paths the container mounts.
fn start(c: &Container, create: Option<&str>) -> Result<()> {
    let _ = std::fs::remove_file(format!("{STOPPED}/{}", c.name));
    hooks(&c.pre)?;
    if let Some(rev) = create {
        let mut cmd = podman(c.rootless);
        cmd.args(["create", "--name", &c.name, "--label", "infra.managed=1", "--label", &format!("infra.revision={rev}")]);
        output(cmd.args(&c.args).arg(&c.image).args(&c.cmd))?;
    }
    output(podman(c.rootless).args(["start", &c.name]))?;
    hooks(&c.post)
}

/// Waits until a dependency is running and, if it has a health check, healthy.
fn wait_ready(c: &Container) -> Result<()> {
    for _ in 0..120 {
        let state = output(podman(c.rootless).args(["inspect", "--format", "{{.State.Status}}", &c.name]))?;
        if state == "running" && (!c.health || healthy(c)) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    Err(format!("{} did not become ready", c.name).into())
}

fn healthy(c: &Container) -> bool {
    podman(c.rootless).args(["healthcheck", "run", &c.name]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// host.toml's `[notify]`.
fn notify_config(d: &Desired) -> Result<&crate::spec::Notify> {
    Ok(d.notify.as_ref().ok_or("this host's host.toml has no [notify]")?)
}

/// Sends an alert (see notify::send): fine if any way worked; the others' errors are logged.
fn notify(d: &Desired, title: &str, message: &str) -> Result<()> {
    let sent = crate::notify::send(notify_config(d)?, title, message, false);
    let errors: Vec<String> = sent.iter().filter_map(|(what, r)| Some(format!("{what}: {}", r.as_ref().err()?))).collect();
    match errors.len() == sent.len() {
        true => Err(errors.join("; ").into()),
        false => Ok(errors.iter().for_each(|e| eprintln!("infra: {e}"))),
    }
}

fn hostname() -> String {
    crate::read_trimmed("/etc/hostname").unwrap_or_default()
}

/// `local watch`, kept running by init. Every minute, unless another operation holds the lock: runs
/// health checks (podman runs none by itself without systemd), starts containers that stopped
/// without `stop` (so at most once a minute), and sends an alert through host.toml's `[notify]`
/// when one has been down or unhealthy for 10 minutes, and again when it is back.
fn watch() -> Result<bool> {
    let mut down: BTreeMap<String, (std::time::Instant, bool)> = BTreeMap::new();
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
        let Some(_l) = try_lock() else { continue };
        if std::path::Path::new(STOPPING).exists() {
            continue;
        }
        let (Ok(d), Ok(have)) = (desired(), existing()) else { continue };
        down.retain(|n, _| d.containers.iter().any(|c| &c.name == n));
        for c in &d.containers {
            let e = have.get(&(c.name.clone(), c.rootless));
            let held = std::path::Path::new(&format!("{STOPPED}/{}", c.name)).exists();
            let running = e.is_some_and(|e| e.state == "running");
            if e.is_some() && !running && !held {
                println!("infra watch: starting {}", c.name);
                if let Err(err) = start(c, None) {
                    eprintln!("infra watch: {}: {err}", c.name);
                }
            }
            if held || running && (!c.health || healthy(c)) {
                if down.remove(&c.name).is_some_and(|(_, sent)| sent) {
                    let _ = notify(&d, &format!("{}: {} is back up", hostname(), c.name), "");
                }
                continue;
            }
            let (since, sent) = down.entry(c.name.clone()).or_insert((std::time::Instant::now(), false));
            if !*sent && since.elapsed() >= std::time::Duration::from_secs(600) {
                let state = e.map_or("missing (apply failed?)".to_string(), |e| format!("{} {}", e.state, e.status));
                *sent = notify(&d, &format!("{}: {} is down", hostname(), c.name), &state)
                    .inspect_err(|err| eprintln!("infra watch: notify: {err}"))
                    .is_ok();
            }
        }
    }
}

fn image_id(c: &Container) -> Option<String> {
    output(podman(c.rootless).args(["image", "inspect", "--format", "{{.Id}}", &c.image])).ok()
}

fn pull(c: &Container) -> Result<()> {
    run(podman(c.rootless).args(["pull", "-q", &c.image]).stdout(Stdio::null()))
}

fn remove(rootless: bool, name: &str) -> Result<()> {
    output(podman(rootless).args(["rm", "-f", name])).map(|_| ())
}

fn build(c: &Container, no_cache: bool) -> Result<()> {
    let dir = format!("{BUILD}/{}", c.name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let ctx = std::fs::File::open(format!("{dir}.ctx")).map_err(|_| format!("{}: build context was not uploaded", c.name))?;
    unpack(std::io::BufReader::new(ctx), &dir, false, c.rootless.then_some(ROOTLESS))?;
    let mut cmd = podman(c.rootless);
    // Host networking: rootful bridges need nftables, which hosts do not have.
    cmd.args(["build", "--pull=newer", "--network=host", "--label", &format!("infra.context={}", c.build.as_deref().unwrap_or_default()), "-t", &c.image]);
    cmd.args(c.build_args.iter().map(|a| format!("--build-arg={a}")));
    if no_cache {
        cmd.arg("--no-cache");
    }
    let r = run(cmd.arg(&dir));
    let _ = std::fs::remove_dir_all(&dir);
    r
}

fn needs_build(c: &Container) -> bool {
    let label = output(podman(c.rootless).args(["image", "inspect", "--format", "{{index .Labels \"infra.context\"}}", &c.image]));
    label.ok().as_deref() != c.build.as_deref()
}

#[derive(Default)]
struct Opts {
    plan: bool,
    build: bool,
    no_cache: bool,
    recreate: bool,
    only: Vec<String>,
}

/// Brings containers to the manifest's state. Failures are reported per container and
/// skip its dependents; unrelated containers are left alone.
fn reconcile(containers: &[Container], o: &Opts) -> Result<bool> {
    let order = crate::spec::validate(containers)?;
    let mut have = existing()?;
    let selected = |n: &str| o.only.is_empty() || o.only.iter().any(|x| x == n);
    let waited_on: BTreeSet<&str> = containers.iter().flat_map(|c| c.after.iter().map(String::as_str)).collect();
    let mut failed: BTreeSet<String> = BTreeSet::new();
    let mut ok = true;
    for c in order {
        if !selected(&c.name) {
            continue;
        }
        let step = |icon: &str, msg: &str| ui::step(icon, &c.name, msg);
        // Taken out first: whatever happens below, a declared container is never "removed". One
        // of its name in the other store (it moved between rootful and rootless) goes.
        let old = have.remove(&(c.name.clone(), c.rootless));
        let moved = have.remove(&(c.name.clone(), !c.rootless)).is_some();
        if let Some(dep) = c.after.iter().find(|d| failed.contains(*d)) {
            step(&ui::red("✖"), &format!("skipped: dependency {dep} failed"));
            failed.insert(c.name.clone());
            ok = false;
            continue;
        }
        let result = (|| -> Result<&str> {
            if moved && !o.plan {
                remove(!c.rootless, &c.name)?;
            }
            let rebuild = c.build.is_some() && (o.build || needs_build(c));
            if o.plan {
                let rev = image_id(c).map(|id| revision(c, &id)).transpose()?;
                return Ok(match (&old, rebuild) {
                    (_, true) => "build + recreate",
                    (None, _) => "create",
                    (Some(e), _) if o.recreate || rev.as_ref() != Some(&e.revision) => "recreate",
                    (Some(e), _) if e.state != "running" => "start",
                    _ => "unchanged",
                });
            }
            if rebuild {
                step(&ui::blue("⚙"), "building image");
                build(c, o.no_cache)?;
            } else if image_id(c).is_none() {
                if c.build.is_some() {
                    return Err("image is missing; run `apply` or `build` from a client".into());
                }
                step(&ui::blue("↓"), &format!("pulling {}", c.image));
                pull(c)?;
            }
            let rev = revision(c, &image_id(c).ok_or("image is missing")?)?;
            write_files(c)?;
            ensure_volumes(c)?;
            let action = match &old {
                Some(e) if e.revision == rev && !o.recreate => {
                    if e.state == "running" {
                        return Ok("unchanged");
                    }
                    "started"
                }
                Some(_) => {
                    remove(c.rootless, &c.name)?;
                    "recreated"
                }
                None => "created",
            };
            start(c, (action != "started").then_some(&rev))?;
            if waited_on.contains(c.name.as_str()) {
                wait_ready(c)?;
            }
            Ok(action)
        })();
        match result {
            Ok("unchanged") => step(&ui::dim("●"), &ui::dim("unchanged")),
            Ok(a @ ("create" | "created")) => step(&ui::green("+"), a),
            Ok(a) if a.contains("recreate") => step(&ui::yellow("~"), a),
            Ok(a) => step(&ui::green("✔"), a),
            Err(e) => {
                step(&ui::red("✖"), &ui::red(&e.to_string()));
                failed.insert(c.name.clone());
                ok = false;
            }
        }
    }
    if o.only.is_empty() {
        for (name, rootless) in have.into_keys() {
            ui::step(&ui::yellow("−"), &name, if o.plan { "remove" } else { "removed" });
            if !o.plan {
                remove(rootless, &name)?;
            }
        }
    }
    Ok(ok)
}

/// Unpacks a bundle (see client::append) into `dir`, new files at relative paths only; with
/// `manifest_only`, manifest.json is returned instead of written. With `owner`, everything (`dir`
/// too) becomes that user's: each file while it is open, the directories (root's until then)
/// last, deepest first. The owner can change nothing in the tree before that, so it cannot point
/// a path that root then chowns elsewhere, as it could during a `chown -R`.
pub fn unpack(mut r: impl Read, dir: &str, manifest_only: bool, owner: Option<u32>) -> Result<Option<Manifest>> {
    let (mut manifest, mut dirs) = (None, BTreeSet::from([std::path::PathBuf::new()]));
    let mut len = [0u8; 2];
    while r.read(&mut len[..1])? == 1 {
        r.read_exact(&mut len[1..])?;
        let mut path = vec![0; u16::from_be_bytes(len) as usize];
        r.read_exact(&mut path)?;
        let path = String::from_utf8(path)?;
        let mut head = [0u8; 10];
        r.read_exact(&mut head)?;
        let size = u64::from_be_bytes(head[2..].try_into().unwrap());
        let mut data = r.by_ref().take(size);
        if !crate::spec::clean(&path) {
            return Err(format!("upload contains a bad path: {path}").into());
        }
        let copied = if manifest_only && path == "manifest.json" {
            let mut json = vec![];
            data.read_to_end(&mut json)?;
            manifest = Some(serde_json::from_slice(&json)?);
            json.len() as u64
        } else {
            let dst = std::path::Path::new(dir).join(&path);
            std::fs::create_dir_all(dst.parent().unwrap())?;
            dirs.extend(std::path::Path::new(&path).ancestors().skip(1).map(|d| d.to_path_buf()));
            let mode = u16::from_be_bytes([head[0], head[1]]) as u32 & 0o777;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&dst)?;
            if let Some(o) = owner {
                std::os::unix::fs::fchown(&f, Some(o), Some(o))?;
            }
            std::io::copy(&mut data, &mut f)?
        };
        if copied != size {
            return Err("upload cut short".into());
        }
    }
    // A subdirectory sorts after its parent.
    for d in dirs.iter().rev().filter(|_| owner.is_some()) {
        std::os::unix::fs::lchown(std::path::Path::new(dir).join(d), owner, owner)?;
    }
    Ok(manifest)
}

/// The applied container `name` is an exact or unique prefix of.
fn find<'a>(containers: &'a [Container], name: &str) -> &'a Container {
    let names: Vec<&str> = containers.iter().map(|c| c.name.as_str()).collect();
    let name = crate::resolve("container", name, &names);
    containers.iter().find(|c| c.name == name).unwrap()
}

/// The value of the first `key=value` of `items` (kernel arguments, host.env lines), unquoted.
fn value<'a>(mut items: impl Iterator<Item = &'a str>, key: &str) -> Option<String> {
    items.find_map(|a| a.strip_prefix(key)?.strip_prefix('=')).map(|v| v.trim_matches('\'').to_string())
}

fn cmdline(key: &str) -> Option<String> {
    value(std::fs::read_to_string("/proc/cmdline").ok()?.split_whitespace(), key)
}

/// A setting of the root's host.env (see client::os_bundle).
fn host_env(key: &str) -> Option<String> {
    value(std::fs::read_to_string("/etc/infra/host.env").ok()?.lines(), key)
}

fn status() -> Result<()> {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let mem: BTreeMap<String, u64> = read("/proc/meminfo").lines()
        .filter_map(|l| { let mut p = l.split_whitespace(); Some((p.next()?.trim_end_matches(':').to_string(), p.next()?.parse().ok()?)) })
        .collect();
    let (total, avail) = (mem.get("MemTotal").copied().unwrap_or(0), mem.get("MemAvailable").copied().unwrap_or(0));
    let up = read("/proc/uptime").split('.').next().unwrap_or("0").parse::<u64>().unwrap_or(0);
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statvfs(c"/data".as_ptr(), &mut vfs) };
    let gib = |blocks: u64| (blocks * vfs.f_frsize) as f64 / (1u64 << 30) as f64;
    ui::header(&hostname());
    let row = |k: &str, v: String| println!("  {:<10} {v}", ui::dim(k));
    row("os", format!("Alpine {} · kernel {} · root {}", read("/etc/alpine-release").trim(), output(Command::new("uname").arg("-r"))?, cmdline("infra.root").unwrap_or("?".into())));
    row("uptime", format!("{}d {}h {}m · load {}", up / 86400, up / 3600 % 24, up / 60 % 60, read("/proc/loadavg").split_whitespace().take(3).collect::<Vec<_>>().join(" ")));
    row("memory", format!("{} MiB used of {} MiB", (total - avail) / 1024, total / 1024));
    row("disk", format!("{:.1} GiB used of {:.1} GiB", gib(vfs.f_blocks - vfs.f_bfree), gib(vfs.f_blocks)));
    // Other clients' requests now running (see net::Session).
    for (peer, via, secs, argv) in net::sessions() {
        let age = match secs { s if s < 60 => format!("{s}s"), s if s < 3600 => format!("{}m", s / 60), s => format!("{}h {}m", s / 3600, s / 60 % 60) };
        row("session", format!("{} {}", argv.strip_prefix("infra local ").unwrap_or(&argv), ui::dim(&format!("· {age} · key {} · {via}", peer.get(..16).unwrap_or(&peer)))));
    }
    if std::path::Path::new(net::RESTARTING).exists() {
        row("daemon", ui::yellow("has a new key or relays: it restarts once the sessions above end"));
    }
    let d = desired()?;
    let have = existing()?;
    let alerts: Vec<&str> = d.notify.iter().flat_map(|n| [n.ntfy.as_ref().map(|_| "ntfy"), n.email.as_ref().map(|_| "email")]).flatten().collect();
    row("alerts", if alerts.is_empty() { ui::yellow("none (host.toml has no [notify])") } else { alerts.join(", ") });
    let m = d.containers;
    println!();
    for c in &m {
        let e = have.get(&(c.name.clone(), c.rootless));
        let (dot, state, detail) = match e {
            Some(e) if e.status.contains("unhealthy") => (ui::yellow("●"), ui::yellow("unhealthy"), e.status.clone()),
            Some(e) if e.state == "running" => (ui::green("●"), ui::green("running"), e.status.clone()),
            Some(e) => (ui::red("●"), ui::red(&e.state), e.status.clone()),
            None => (ui::red("○"), ui::red("missing"), String::new()),
        };
        let mode = if c.rootless { "rootless" } else { "root" };
        let image = e.map_or(&c.image, |e| &e.image);
        println!("  {dot} {:<22} {:<20} {:<26} {} {}", ui::bold(&c.name), state, ui::dim(&detail), ui::dim(mode), ui::dim(&image));
    }
    for (name, _) in have.keys().filter(|(n, r)| !m.iter().any(|c| &c.name == n && c.rootless == *r)) {
        println!("  {} {:<22} {}", ui::yellow("●"), ui::bold(name), ui::yellow("not in applied config"));
    }
    Ok(())
}

/// With `key_file` (the initramfs, for `infra <host> unlock`), it only serves requests.
pub fn daemon(key_file: Option<&String>) -> i32 {
    let path = key_file.cloned().unwrap_or_else(|| format!("{STATE}/identity"));
    // Containers come up in the background; the API never waits for them.
    if key_file.is_none() && !std::path::Path::new("/run/infra/booted").exists() {
        std::fs::create_dir_all("/run/infra").ok();
        std::fs::write("/run/infra/booted", b"").ok();
        let child = Command::new("/proc/self/exe").args(["local", "boot"]).stdin(Stdio::null()).spawn();
        std::thread::spawn(move || child.map(|mut c| c.wait()));
    }
    let port = host_env("PORT").and_then(|p| p.parse().ok()).unwrap_or(net::PORT);
    match net::daemon(path, port) {
        Ok(()) => 0,
        Err(e) => die(&e.to_string()),
    }
}

/// The ids of the roots in /data/roots: numbers, compared as such.
fn roots() -> Result<Vec<u32>> {
    Ok(std::fs::read_dir("/data/roots")?.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
}

/// The running root's id.
fn current_root() -> Result<u32> {
    Ok(cmdline("infra.root").and_then(|r| r.parse().ok()).ok_or("no infra.root in the kernel cmdline")?)
}

/// Applies the host's keys from the client (see client::key_files) in place, for sync, regenerate
/// and each step of `infra rotate`: LUKS keys (see boot luks), the trusted client keys and relays in
/// every root, the applied secrets.toml re-encrypted for a new secrets key, and a remote-unlock host's
/// initramfs (running and staged root) rebuilt when its boot key, clients or relays changed. With `sync`, config/
/// (client key, host addresses) is added to the cnc's /data/infra/config (uid 1000); nothing there
/// is deleted.
fn rekey(src: &str) -> Result<()> {
    let current = current_root()?;
    // By the disk, like boot stage: host.toml's infra.key may have changed since install.
    if std::path::Path::new("/dev/mapper/data").exists() {
        run(Command::new("/usr/lib/infra/boot").args(["luks", &format!("{src}/luks")]))?;
        // infra.key=tpm: boot stage seals it to each root it stages (see pcr.rs). On the volume it
        // opens, readable by root only, who can read the volume's key from the kernel anyway.
        if cmdline("infra.key").as_deref() == Some("tpm") {
            let luks = std::fs::read_to_string(format!("{src}/luks"))?;
            write_private(format!("{STATE}/luks"), luks.lines().find_map(|l| l.strip_prefix("key ")).ok_or("the bundle has no LUKS key")?.as_bytes())?;
        }
    }
    let boot_key = std::fs::read(format!("{src}/boot-identity"))?;
    let mut restage = vec![];
    for r in roots()? {
        // A build that was cut short (its client hung up) has none; the next commit removes it.
        if !std::path::Path::new(&format!("/data/roots/{r}/etc/infra")).is_dir() {
            continue;
        }
        let mut changed = false;
        for f in ["clients", "relays"] {
            let (new, dst) = (std::fs::read(format!("{src}/{f}"))?, format!("/data/roots/{r}/etc/infra/{f}"));
            changed |= std::fs::read(&dst).ok().as_ref() != Some(&new);
            std::fs::write(&dst, new)?;
        }
        // Only remote-unlock roots have one (see os/build-root); their initramfs holds it, the
        // clients and the relays.
        let path = format!("/data/roots/{r}/etc/infra/boot-identity");
        let Ok(k) = std::fs::read(&path) else { continue };
        if k != boot_key {
            write_private(&path, &boot_key)?;
            changed = true;
        }
        if changed && r >= current {
            restage.push(r);
        }
    }
    let applied = format!("{STATE}/secrets.toml");
    if let (Ok(text), Ok(old)) = (std::fs::read_to_string(&applied), std::fs::read_to_string(format!("{STATE}/secrets-key"))) {
        let new = std::fs::read_to_string(format!("{src}/secrets-key"))?;
        write_private(&applied, crate::secrets::rekey(&text, old.trim(), new.trim())?.as_bytes())?;
    }
    for f in ["identity", "secrets-key"] {
        write_private(format!("{STATE}/{f}"), &std::fs::read(format!("{src}/{f}"))?)?;
    }
    let config = std::path::PathBuf::from(format!("{src}/config"));
    if config.is_dir() {
        let mut files = vec![];
        crate::client::walk(&config, &mut |f| files.push(f.to_path_buf()))?;
        // The cnc's user owns them (and the directories up to /data/infra/config).
        for f in files {
            let rel = f.strip_prefix(&config)?;
            write_private(std::path::Path::new("/data/infra/config").join(rel), &std::fs::read(&f)?)?;
            for p in rel.ancestors() {
                std::os::unix::fs::lchown(std::path::Path::new("/data/infra/config").join(p), Some(1000), Some(1000))?;
            }
        }
    }
    for r in restage {
        restage_root(r, current)?;
    }
    Ok(())
}

/// Rebuilds root `r`'s boot files, e.g. a remote-unlock initramfs, which holds the root's boot key
/// and infra binary: the running root `current` as the default, another one as the staged trial.
fn restage_root(r: u32, current: u32) -> Result<()> {
    if r == current {
        return run(Command::new("/usr/lib/infra/boot").args(["stage", "/", &r.to_string()]));
    }
    let root = format!("/data/roots/{r}");
    run(Command::new(format!("{root}/usr/lib/infra/boot")).args(["stage", &root, &r.to_string(), "try"]))
}

/// Unpacks the client's bundle (stdin, at most `limit` bytes) into `dir`, made afresh with `mode`,
/// runs `f` on it with the bundle's manifest.json (if any) and removes it, whatever happened: no
/// stale keys, build contexts or secrets.toml copies stay behind.
fn with_bundle<T>(dir: &str, mode: u32, limit: u64, f: impl FnOnce(&str, Option<Manifest>) -> Result<T>) -> Result<T> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::DirBuilder::new().mode(mode).create(dir)?;
    let r = unpack(std::io::stdin().lock().take(limit), dir, true, None).and_then(|m| f(dir, m));
    let _ = std::fs::remove_dir_all(dir);
    r
}

/// Runs `sh -c script` detached, so it outlives this process and the client connection.
fn detach(script: &str) -> Result<()> {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    unsafe { cmd.pre_exec(|| { libc::setsid(); Ok(()) }) };
    cmd.spawn()?;
    Ok(())
}

pub fn local(args: &[String]) -> i32 {
    let r = (|| -> Result<bool> {
        let cmd = args.first().map(String::as_str).unwrap_or("");
        let rest = &args[args.len().min(1)..];
        let flag = |f: &str| rest.iter().any(|a| a == f);
        let only: Vec<String> = rest.iter().filter(|a| !a.starts_with('-')).cloned().collect();
        // Commands that change the host run one at a time.
        let _l = matches!(cmd, "plan" | "apply" | "boot" | "pull" | "reset" | "start" | "stop" | "restart" | "copy-bin" | "prune" | "regenerate" | "rekey").then(lock);
        match cmd {
            "status" => status().map(|_| true),
            "pcrs" => crate::pcr::main(rest).map(|_| true),
            // 0711: rootless builds reach their own (owned) context directory inside.
            "plan" | "apply" => with_bundle(BUILD, 0o711, 4 << 30, |_, new| {
                let new = new.ok_or("bundle has no manifest.json")?;
                let secrets = format!("{BUILD}/secrets.toml");
                let mut o = Opts { plan: cmd == "plan", build: flag("--build"), no_cache: flag("--no-cache"), recreate: flag("--recreate"), only };
                if o.plan {
                    return reconcile(&render_all(&new, &secrets)?.containers, &o);
                }
                // A partial apply only replaces the named declarations.
                let mut stored = if o.only.is_empty() { Manifest::default() } else { load_manifest()? };
                stored.host = new.host;
                stored.notify = new.notify;
                stored.sources.retain(|s| !o.only.contains(&s.name));
                stored.sources.extend(new.sources.into_iter().filter(|s| o.only.is_empty() || o.only.contains(&s.name)));
                // Render before storing anything: a broken declaration or secret changes nothing.
                let d = render_all(&stored, &secrets)?;
                save_manifest(&stored, &secrets)?;
                store_desired(&d)?;
                o.only.retain(|n| d.containers.iter().any(|c| &c.name == n));
                reconcile(&d.containers, &o)
            }),
            "boot" => {
                let _ = Command::new("/usr/lib/infra/boot").arg("commit").status();
                let _ = Command::new("/usr/lib/infra/boot").arg("calibrate").status();
                let d = desired()?;
                store_desired(&d)?;
                reconcile(&d.containers, &Opts::default())
            }
            "pull" | "reset" => {
                let m = desired()?.containers;
                let only: Vec<String> = only.iter().map(|n| find(&m, n).name.clone()).collect();
                if cmd == "pull" {
                    for c in m.iter().filter(|c| c.build.is_none() && (only.is_empty() || only.contains(&c.name))) {
                        ui::step(&ui::blue("↓"), &c.name, &c.image);
                        pull(c)?;
                    }
                }
                reconcile(&m, &Opts { recreate: cmd == "reset", only, ..Default::default() })
            }
            "start" | "stop" | "restart" => {
                let m = desired()?.containers;
                for name in &only {
                    let c = find(&m, name);
                    let name = &c.name;
                    if cmd != "start" {
                        std::fs::create_dir_all(STOPPED)?;
                        std::fs::write(format!("{STOPPED}/{name}"), b"")?;
                        output(podman(c.rootless).args(["stop", name]))?;
                    }
                    if cmd != "stop" {
                        write_files(c)?;
                        start(c, None)?;
                    }
                    ui::step(&ui::green("✔"), name, &format!("{cmd}{}", if cmd == "stop" { "ped" } else { "ed" }));
                }
                Ok(true)
            }
            "logs" | "attach" => {
                let c = find(&desired()?.containers, only.first().ok_or(format!("{cmd} needs a container"))?).clone();
                let mut p = podman(c.rootless);
                p.arg(cmd);
                if flag("-f") {
                    p.arg("-f");
                }
                Err(p.arg(&c.name).exec().into())
            }
            "exec" | "cnc" => {
                let m = desired()?.containers;
                let (c, argv, tty) = if cmd == "cnc" {
                    let c = m.iter().find(|c| !c.login.is_empty()).ok_or("this host has no cnc container")?;
                    (c, c.login.clone(), true)
                } else {
                    let dash = rest.iter().position(|a| a == "--").ok_or("usage: exec <container> [-t] -- argv")?;
                    // Only before `--`: after it, -t belongs to the command.
                    (find(&m, &rest[0]), rest[dash + 1..].to_vec(), rest[..dash].iter().any(|a| a == "-t"))
                };
                let mut p = podman(c.rootless);
                p.args(["exec", if tty { "-it" } else { "-i" }, "--detach-keys="]);
                if let Ok(term) = std::env::var("TERM") {
                    p.arg(format!("--env=TERM={term}"));
                }
                Err(p.arg(&c.name).args(argv).exec().into())
            }
            // Packages only change with a new root (regenerate); this swaps just the infra binary.
            "copy-bin" => {
                let mut bin = vec![];
                std::io::stdin().take(1 << 30).read_to_end(&mut bin)?;
                // ELF class, byte order and machine must match the running binary.
                if bin.get(..20) != std::fs::read("/proc/self/exe")?.get(..20) {
                    return Err("the uploaded file is not an infra binary built for this host".into());
                }
                // /usr/bin/infra links here; containers mount the directory, so they see the new file.
                let path = "/usr/lib/infra/bin/infra";
                if std::fs::read(path).ok().as_ref() == Some(&bin) {
                    println!("{} the host already runs this binary", ui::dim("●"));
                    return Ok(true);
                }
                std::fs::write(format!("{path}.new"), &bin)?;
                std::fs::set_permissions(format!("{path}.new"), std::fs::Permissions::from_mode(0o755))?;
                std::fs::rename(format!("{path}.new"), path)?;
                // A remote-unlock initramfs has its own copy, which must speak this binary's protocol.
                if std::path::Path::new("/etc/infra/boot-identity").exists() {
                    let current = current_root()?;
                    restage_root(current, current)?;
                }
                // init restarts both with the new binary. watch only works holding the lock, which
                // this command holds, so it is stopped between rounds.
                let _ = Command::new("pkill").args(["-f", "^/usr/bin/infra local watch"]).status();
                println!("{} infra binary replaced; the daemon restarts in 2s", ui::green("✔"));
                detach("sleep 2; pkill -f '^/usr/bin/infra daemon'")?;
                Ok(true)
            }
            "reboot" => {
                println!("{} rebooting", ui::yellow("↻"));
                detach("sleep 1; /usr/lib/infra/boot reboot").map(|_| true)
            }
            "prune" => each_store(|rootless| run(podman(rootless).args(["image", "prune", "-a", "-f", "--build-cache"]))).map(|_| true),
            // Used by rc at shutdown; takes no lock, so a running apply cannot hold it up.
            "stop-all" => {
                std::fs::write(STOPPING, b"")?;
                each_store(|rootless| run(podman(rootless).args(["stop", "-a", "-t", "10"]))).map(|_| true)
            }
            "watch" => watch(),
            // A test through each way the declaration sets.
            "notify" => {
                let d = desired()?;
                let text = if rest.is_empty() { "test".to_string() } else { rest.join(" ") };
                let mut ok = true;
                for (what, r) in crate::notify::send(notify_config(&d)?, &format!("{}: test", hostname()), &text, true) {
                    match r {
                        Ok(()) => println!("{} {what}: sent", ui::green("✔")),
                        Err(e) => {
                            println!("{} {what}: {}", ui::red("✖"), ui::red(&e.to_string()));
                            ok = false;
                        }
                    }
                }
                Ok(ok)
            }
            // Root-only tmpfs: these bundles carry keys.
            "regenerate" => with_bundle("/run/infra/regenerate", 0o700, 1 << 30, |src, _| {
                let id = (roots()?.into_iter().max().unwrap_or(0) + 1).to_string();
                let root = format!("/data/roots/{id}");
                // Keys first: a root that could not be unlocked is never staged.
                let r = rekey(src)
                    .and_then(|_| run(Command::new("sh").arg(format!("{src}/os/build-root")).args([src, &root])))
                    .and_then(|_| run(Command::new(format!("{root}/usr/lib/infra/boot")).args(["stage", &root, &id, "try"])));
                if let Err(e) = r {
                    let _ = std::fs::remove_dir_all(&root);
                    return Err(e);
                }
                println!("{} root {id} staged. The next {} boots it once; it becomes the default after infra starts.", ui::green("✔"), ui::bold("reboot"));
                Ok(true)
            }),
            "rekey" => with_bundle("/run/infra/rekey", 0o700, 1 << 20, |src, _| rekey(src)).map(|_| {
                println!("{} keys replaced", ui::green("✔"));
                true
            }),
            // Used by rc at shutdown: reboot with an argument for the firmware ("0 tryboot").
            "restart2" => {
                let arg = std::ffi::CString::new(rest.join(" "))?;
                unsafe { libc::syscall(libc::SYS_reboot, libc::LINUX_REBOOT_MAGIC1, libc::LINUX_REBOOT_MAGIC2, libc::LINUX_REBOOT_CMD_RESTART2, arg.as_ptr()) };
                Err(std::io::Error::last_os_error().into())
            }
            _ => Err(format!("unknown local command '{cmd}'").into()),
        }
    })();
    match r {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => die(&e.to_string()),
    }
}
