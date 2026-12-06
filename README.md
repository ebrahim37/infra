# infra-template2

Declarative Alpine + Podman hosts, managed by one binary, `infra`. Each host boots a
read-only-by-convention root from its data volume (LUKS, unless it has no `infra.key`), runs `infra daemon` on port 7350,
and reconciles containers declared in this repo.

## Layout

```
infra/                 the Rust crate (client, host daemon, protocol)
os/                    host root: package list, rootfs overlay, initramfs init, image builder
<host>/host.toml       address, listen_port, arch, boot, cmdline, packages,
                       ip ("addr/prefix [gateway]", static IPv4 replaces DHCP), dns,
                       sysctl (table, as the root's /etc/sysctl.d/90-host.conf)
<host>/services/<stack>/*.toml   container declarations (symlink shared stacks from shared/services/)
shared/                shared stacks and cnc image parts
secrets.toml           encrypted values (`infra secrets`); sections per host plus `shared`
```

Host disk: FAT `BOOT` partition (firmware, `r<id>/` per root) + a LUKS2 partition (plain
ext4 without `infra.key`) holding `/data` (`roots/`, `state/`, `volumes/`, `containers/`).

## Client setup (once)

1. `infra keygen` → `~/.config/infra/key`. Its public half is baked into every image as the only
   trusted client; every other key (host, boot, LUKS, secrets) is derived from it. Another client
   (or a cnc, after `sync`) gets a copy.
2. Podman. For hosts of another arch: binfmt for that arch and an infra binary built for it
   (`infra/build.sh --arm` → `infra/objects/target-arm/aarch64-unknown-linux-musl/release/infra`; also
   `--x86`), passed as `--infra-bin`.

## New host

1. Create `<host>/host.toml`, `<host>/services/`, and the host's section in `secrets.toml` (`infra secrets`).
2. `infra <host> install [--infra-bin <path>]` → `out/<host>/disk.img`, with a random install key
   (for `infra.key=remote` also as its initramfs's boot key), new for every image and kept in
   `~/.config/infra/installing/<host>`, so no first contact is trust on first use. Only this client
   accepts it, and only until the host's first `sync`, so the image (and any older one) is harmless
   once the host is set up. It holds no other key (no secrets key, no LUKS key).
3. Write the image to the boot disk (check the target disk first).
4. First boot (`infra.install` in the kernel cmdline): the initramfs gets the unlock key (see
   below), creates the data partition on the rest of the disk (the one whose BOOT partition
   `infra.boot=` names by FAT UUID), moves the install key into it (overwriting it on BOOT), unpacks root 1,
   replaces `infra.install` with `infra.luks=<uuid>` (or `infra.data=<uuid>` without a key), and
   boots. The daemon listens on 7350.
5. `infra <host> sync` (right away): the host key, replacing the install key (and the boot key, for
   which a remote-unlock host rebuilds its initramfs), and the host's other keys (secrets key; on a keyed disk, the derived LUKS key as recovery key), then client key + host
   addresses to `/data/infra/config` for its cnc.
6. `infra <host> apply`: the host decrypts the referenced secrets into tmpfs, builds images and
   starts containers.

### Unlock key (`infra.key=` in cmdline)

| | `otp` | `remote` | `file:<path>` | (none) |
|---|---|---|---|---|
| For | Raspberry Pi | no TPM (VPS) | QEMU tests | data that needs no encryption |
| Key lives in | the Pi's OTP | nowhere: derived from the client key | a file the initramfs sees | — (plain ext4, no LUKS) |
| Reboots unattended | yes | no: `infra <host> unlock` each boot | yes | yes |
| Disk taken alone | stays locked | stays locked | depends on the file | readable |
| Whole machine taken | unlocks, and gives away every host (see Security model) | stays locked | unlocks | readable |
| Weak spot | anyone booting the Pi can read the OTP | BOOT is not authenticated (below) | — | nothing is encrypted |

- Every keyed disk also opens with its derived LUKS key, HKDF-SHA256 of the client key per host
  name (added by `sync` and `regenerate`, replaced by `rotate`).
  `infra <host> recovery-key` prints it, e.g. to open an `otp` disk whose Pi died:
  `cryptsetup open /dev/sdX2 data` on another machine. It changes with every `rotate`.
- `otp`: a random 256-bit key programmed into the OTP on first boot (irreversible, once per board).
- `remote`: the initramfs gets an address (DHCP and host.toml's `ip`) and runs infra with a
  separate boot key (derived from the client key, like the host key). `infra <host> unlock` sends
  the derived LUKS key, so it works anywhere the client key is; also at install, where it
  formats the volume (with the install key until the first `sync`). The boot key sits unencrypted on BOOT, so someone with a
  disk copy *and* control of the network path could impersonate the host and catch the key.
  Nor is anything else on BOOT authenticated (no Secure Boot or TPM): whoever can write the disk,
  such as the VPS provider, can replace the initramfs and catch the key at the next `unlock`,
  without touching the network.
- `file:<path>`: nothing is mounted for it (e.g. QEMU fw_cfg).

### Platform status

- **Pi 4 (`boot = "rpi"`)**: complete. Trial boots use the firmware's `tryboot`.
- **x86 (`boot = "efi"`)**: everything after the kernel starts works (tested in QEMU), but
  there is no EFI loader or one-shot trial boot yet. Unlock: `remote` (tested in QEMU);
  no TPM2 support yet.

## Day to day

`infra <host|all> <command> [args]`, or `infra <command>` for the ones without a host. Unique
prefixes work for hosts, commands and containers (`infra o rest tail`).

**In the repo** (they read declarations, `os/` or `secrets.toml`; with the repo only on vps1, run
them in its cnc):

| Command | What it does |
|---|---|
| `plan [containers]` | Show what `apply` would change |
| `apply [containers]` | Upload declarations + encrypted secrets.toml; create, recreate, start or remove containers to match |
| `build <containers>` | Rebuild local images and recreate their containers |
| `cnc reset` | Rebuild the host's cnc from scratch |
| `regenerate [--infra-bin <path>]` | Build a fresh root (packages, kernel, initramfs); the next reboot tries it once |
| `install [--infra-bin <path>]` | Build `out/<host>/disk.img` locally |
| `infra secrets [encrypt \| set <section.enc_x>]` | Edit `secrets.toml` (see Secrets) |
| `infra update [images] [--check]` | Pin images to the newest tag of the same shape (see Containers) |
| `infra rotate` | Replace the client key and every key derived from it, everywhere (see below) |

**Anywhere with `~/.config/infra/`** (any client, including every cnc):

| Command | What it does |
|---|---|
| `status` | Host overview (OS, root, uptime, memory, disk) and each container's state |
| `pull [containers]` | Pull newer images; recreate containers whose image changed |
| `start` / `stop` / `restart <containers>` | Start, stop or restart containers |
| `reset <containers>` | Recreate containers from their declaration (volumes are kept) |
| `logs <container> [-f]` | Container logs |
| `exec [container] [-t] -- argv` | Run a command on the host or in a container; no argv opens a shell (as another user: `exec c -t -- su user`) |
| `attach <container>` | Attach to the main process (`tty`/`interactive` containers); Ctrl-P Ctrl-Q detaches |
| `cnc` | Log into the host's cnc |
| `copy-bin <path>` | Replace the host's infra binary (the daemon restarts); packages, kernel included, change only with `regenerate` |
| `reboot` | Graceful: containers stopped, /data remounted read-only, staged root tried once |
| `prune` | Remove unused images and build cache |
| `sync` | Send the host its keys, and the client key + host addresses to its cnc |
| `unlock` | Send the derived LUKS key to a remote-unlock host waiting in its initramfs |
| `recovery-key` | Print the host's derived LUKS key, to open its disk on another machine |

**Setup and host side**: `infra keygen [file]` creates a client key (default
`~/.config/infra/key`). `infra daemon` and `infra local <op>` are the host side (started by init,
run by the daemon for clients).

Logs: `infra <host> logs <container> [-f]` (container output, on disk, 10 MiB per container);
`infra <host> exec -- logread [-f]` (the infra daemon and host services, 1 MiB in RAM);
`infra <host> exec -- dmesg` (kernel, RAM). Host logs do not survive a reboot.


### Secrets

`infra secrets` (in the repo) opens `secrets.toml` decrypted in `$VISUAL`/`$EDITOR`, in a
file only you can read, in tmpfs (`/dev/shm`) removed when the editor exits. Copies the editor makes
itself are up to its config, as with `pass`: the cnc's vim and neovim configs keep no swap, undo or
backup file and no viminfo/shada for files in `/dev/shm`; add the same to your own editor's config
(see `shared/cnc/common/vimrc` and `.config/nvim/lua/opts.lua`). Saving encrypts every `enc_*` value (a string set as `enc_x = "..."` at the start
of a line, directly in a `[section]`) on its own, with ChaCha20-Poly1305 under a key derived
from the client key, bound to its `section.key`; one written any other way is refused, so it never
stays plain text. Declarations use `enc_x` as `{{ section.x }}`, which marks what uses it as secret;
`{{ host.x }}` is the host's own section, and `{{ host.hostname }}` the host's name (its folder's).
For scripts and agents, which should not read secrets: `infra secrets encrypt` encrypts the plain
`enc_*` values of a secrets.toml edited directly, and `infra secrets set section.enc_x` sets one
from stdin (`openssl rand -hex 32 | infra secrets set vps1.enc_x`). `plan`, `apply` and `build`
first render the host's declarations locally against the encrypted file (nothing is decrypted), so
an undefined `{{ section.x }}`, another host's encrypted value or an unencrypted `enc_*` value
stops them before anything is uploaded.
Values you did not change keep their ciphertext, so diffs show what changed. Hosts get the
secrets key with `sync`, `regenerate` and `rotate` (`/data/state/secrets-key`), and with each apply only
`[shared]`'s and their own section's encrypted values (plain values of every section, which
declarations may use). A cnc has the client key, so `infra secrets` works there too.

### Replacing the client key

`infra rotate`, in the repo, replaces the client key and everything derived from it (host, boot,
LUKS/recovery and secrets keys) on every host in `~/.config/infra/hosts/` and on their cncs, and
re-encrypts `secrets.toml`, in place: nothing is regenerated or rebooted.

1. It makes `key.next`, and every host trusts it too (keyed disks also open with its LUKS key).
2. `key.next` becomes `key` (the old one `key.old`); `secrets.toml` is re-encrypted; every host
   gets its new keys (re-encrypting its copy of `secrets.toml`), trusts only the new client key,
   and its cnc gets the key (`sync`). Remote-unlock hosts rebuild the initramfs of their running
   root, and of a staged one, with the new boot key.
3. It deletes `key.old`.

A host that fails stops it at that step; running `infra rotate` again carries on (delete the
`hosts/` file of a host that is gone for good). Commit `secrets.toml` afterwards. Clients outside
cncs (your workstation) keep the old key: copy `~/.config/infra/key` from a cnc. Old
`secrets.toml` versions in git stay readable with the old key; after a leak, change the secrets
themselves.

## Containers

A declaration's keys are infra's (`image`, `build`, `from`, `rootless`, `volume`, `env-file`,
`secret`, `pre`, `post`, `after`, `login`, `cmd`, `file-owner`, `check-updates`) or
podman flags (`network = "host"`, `tty = true`, ...). Volumes: `name:/dst` → `/data/volumes/name`,
`./path:/dst` → a rendered repo file or directory (a directory is always mounted read-only, so a
container cannot plant symlinks where the host writes as root; executable files stay
executable), `/abs:/dst` → a host path. `env-file = ["./x.env"]` is rendered the same way. No
podman volumes or podman secrets: secrets are rendered into tmpfs and bind-mounted read-only.
A `./` file is mounted writable, at `/run/infra/files/<declaration>/<path>` on the host
(`/run/infra/secrets/...` when it uses an encrypted value); another rootless container can mount
that path to share it (headplane editing headscale's config). Edits last until the next apply
or reboot, which write the repo's version again.
Rootful containers use host networking (the host has no nftables for bridges); rootless ones
get pasta and may publish ports from 1024 up; a host that needs lower ones sets
`sysctl = { "net.ipv4.ip_unprivileged_port_start" = 53 }` in host.toml (then `regenerate`). A
rootless container reaches the rootless podman API at `/run/user/990/podman/podman.sock` by
mounting it (it shows rootless containers only).

Untested, for homelab (stremio): a rootless container using the GPU (`device = "/dev/dri"`,
`group-add = "keep-groups"`) needs uid 990 in the group that owns `/dev/dri/*` on the host, and
maybe an mdev.conf rule giving the nodes that group (devtmpfs makes them root-only).

`build = [dirs]` merges the directories into one build context with a `Containerfile` at its
root. Base images go in the declaration, as build arguments: `from = { BASE = "alpine:3.24@sha256:..." }`
with `ARG BASE` / `FROM $BASE` in the Containerfile (one argument per `FROM` of a multi-stage build).

`infra local watch` (kept running by init) checks every minute: it runs health checks (podman
runs none by itself without systemd), starts containers that stopped by themselves (not those
stopped with `stop`; at most once a minute, so a crash loop is slowed down) and, when one has
been down or unhealthy for 10 minutes, sends an alert, and another when it is back. Where to is a
declaration holding only a `[notify]` table (`shared/services/notify`): `ntfy = "http(s)://host/topic"`,
and/or email over SMTP with TLS (`smtp = "smtps://host"`, `smtp-user`, `smtp-password`, `from`,
`to`; `from` may be `Name <address>`), used when ntfy fails or is not set. infra sends them itself (no container, no curl);
`infra <host> notify [text]` sends a test each way.

Images are pinned by digest: `image = "repo:1.2.3@sha256:..."`, and so are `from` images.
`infra update [names] [--check]` (in the repo, for every host at once) moves each to the newest
tag of the same shape (`5.3` → `5.4`, never `5.4.1`; `v1.2.3` → `v1.2.4`; `1.2-alpine` →
`1.3-alpine`; a tag like `latest` only gets a new digest) and pins its digest; `--check` only
lists the changes. Then `apply` to the hosts. `check-updates = "digest"` keeps the tag (only its
digest moves) and reports newer ones (`tinyauth v5-distroless (unchanged) · v6-distroless is
out`): for images whose upgrades are planned by hand. `check-updates = false` leaves a
declaration alone.

## Security model

- API: Noise XK with two pre-shared keys (`Noise_XKpsk1+psk2_25519_ChaChaPoly_SHA256`). psk1,
  HKDF-SHA256 of the host key's seed, keeps X25519's failure from letting anyone fake either side;
  psk2, an ML-KEM-768 shared secret from the client's ephemeral key, keeps recorded sessions sealed
  against a quantum computer even after the host key leaks. The client's first message ends in
  WireGuard's mac1, a keyed hash under the host's public key, which only clients know (it is
  derived): anything without it is dropped after that one hash, with no reply at all. The client
  proves its key in the third message, after the host's fresh ephemeral key, so (as with SSH) a
  recorded handshake can never be replayed into a session, and no clock is involved. That message
  also carries an ML-DSA-44 signature of the handshake (hybrid, like SSH's mldsa44-ed25519 keys), so
  posing as a client takes its key, even with a quantum computer and the host's key. A stolen host
  key lets its holder pose as that host, never run commands on it; but posing as the host, it gets
  what clients send: the client key with the next `sync`. The host's key (and its initramfs's) is
  HKDF-SHA256 of the client key per host name, so clients recompute it and pin nothing; install
  images hold another one (see New host). Each key file's X25519 and ML-DSA-44 keys are HKDF-SHA256
  of it; a host's `/etc/infra/clients` holds both public keys per trusted client key. One first
  message made for one host opens on no other.
  Until its handshake is done (5 seconds at most), a connection is one of at most 4 per source
  (IPv4 address or IPv6 /48) and 256 in all; more are refused, like OpenSSH's `MaxStartups` and
  `PerSourceMaxStartups`. One machine cannot lock clients out; many can, as with SSH. Sessions
  (finished handshakes) are not limited: they hold the client key, which can do anything anyway.
- Time comes over NTS (chrony), not plain NTP.
- Host keys come with `sync`, every `regenerate` and `rotate` (which write `/data/state/identity`;
  the daemon presents it from the next connection). They change only with the client key: during a
  rotation clients also accept those derived from `key.old`. A leaked host key is replaced by
  replacing the client key (`infra rotate`).
- `/data/state` (host identity, secrets key) and `/data/infra` (cnc keys) are root-only directories;
  rootless containers run as uid 990 (not 1000, the cnc user's). Back up `/data/volumes`: the rest
  comes back with `sync` and `regenerate`, and the cnc's sshd host key is in secrets.toml.
- Secrets are decrypted on the host into tmpfs, only the values a container references.
- Every host holds the client key (`sync`, for its cnc) and the secrets key. Root on any one host, or
  physical possession of an `otp` host (it unlocks itself), therefore means root on every host,
  every secret in `secrets.toml` and the LUKS keys of `remote` hosts (derived from the client key).
