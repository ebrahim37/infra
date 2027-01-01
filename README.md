# infra-template2

Declarative Alpine + Podman hosts, managed by one binary, `infra`. Each host boots a
read-only-by-convention root from its data volume (LUKS, unless it has no `infra.key`), runs `infra daemon` (iroh, on UDP port 7350 and at a relay),
and reconciles containers declared in this repo.

## Layout

```
src/                   the Rust crate (client, host daemon, protocol) and its build.sh
os/                    host root: rootfs overlay, initramfs init, image builder
<host>/host.toml       address, listen_port, arch, boot, cmdline, packages,
                       ip ("addr/prefix [gateway]", replaces dhcpcd for its family), dns,
                       sysctl (table, as the root's /etc/sysctl.d/90-host.conf),
                       respawn (commands init keeps running, as inittab lines),
                       notify (where alerts go), include (shared pieces such as
                       shared/hosts.toml, like declarations')
<host>/<stack>/<name>.cont.toml   container declarations (symlink shared stacks from shared/);
                       other .toml files there are pieces declarations include
shared/                shared stacks, cnc image parts and files declarations include
secrets.toml           encrypted values (`infra secrets`); sections per host plus `shared`
```

Host disk: FAT `BOOT` partition (firmware or EFI loader, `r<id>/` per root) + a LUKS2 partition (plain
ext4 without `infra.key`) holding `/data` (`roots/`, `state/`, `volumes/`, `containers/`).

## Client setup (once)

1. `infra keygen` → `~/.config/infra/key`. Its public half is baked into every image as the only
   trusted client; every other key (host, boot, LUKS, secrets) is derived from it. Another client
   (or a cnc, after `sync`) gets a copy.
2. Podman. For hosts of another arch: binfmt for that arch and an infra binary built for it
   (`src/build.sh --arm` → `src/objects/target-arm/aarch64-unknown-linux-musl/release/infra`; also
   `--x86`), passed as `--infra-bin`.
3. Optionally `~/.config/infra/relays`: iroh relay URLs, one per line, where `n0` stands for n0's
   public relays (also what a missing file means), e.g. `https://relay.example.com` then `n0` as the fallback.

## New host

1. Create `<host>/host.toml`, the host's declarations in `<host>/`, and the host's section in `secrets.toml` (`infra secrets`).
2. `infra <host> install [--infra-bin <path>]` → `out/<host>/disk.img`, with a random install key
   (for `infra.key=remote` also as its initramfs's boot key), new for every image and kept in
   `~/.config/infra/installing/<host>`, so no first contact is trust on first use. Only this client
   accepts it, and only until the host's first `sync`, so the image (and any older one) is harmless
   once the host is set up. Until then a copy of the image is the host: whoever runs it can take the
   first `sync` (client key included) through the relays, from anywhere, so sync right away and keep
   copies of the image to yourself. It holds no other key (no secrets key, no LUKS key).
3. Write the image to the boot disk (check the target disk first).
4. First boot (`infra.install` in the kernel cmdline): the initramfs gets the unlock key (see
   below), creates the data partition on the rest of the disk (the one whose BOOT partition
   `infra.boot=` names by FAT UUID), moves the install key into it (overwriting it on BOOT), unpacks root 1,
   replaces `infra.install` with `infra.luks=<uuid>` (or `infra.data=<uuid>` without a key), and
   boots. The daemon listens on UDP 7350 and at its closest relay.
5. `infra <host> sync` (right away): the host key, replacing the install key (and the boot key, for
   which a remote-unlock host rebuilds its initramfs), the relays, and the host's other keys (secrets key; on a keyed disk, the derived LUKS key as recovery key), then client key, relays and host
   addresses to `/data/infra/config` for its cnc.
6. `infra <host> apply`: the host decrypts the referenced secrets into tmpfs, builds images and
   starts containers.

### Unlock key (`infra.key=` in cmdline)

| | `otp` | `tpm` | `remote` | `file:<path>` | (none) |
|---|---|---|---|---|---|
| For | Raspberry Pi | x86 with a TPM 2.0 | no TPM (VPS), or a Pi that must not unlock itself | QEMU tests | data that needs no encryption |
| Key lives in | the Pi's OTP | derived from the client key, sealed by the TPM | nowhere: derived from the client key | a file the initramfs sees | — (plain ext4, no LUKS) |
| Reboots unattended | yes | yes, but `infra <host> unlock` once per new root, firmware or client key | no: `infra <host> unlock` each boot | yes | yes |
| Disk taken alone | stays locked | stays locked | stays locked | depends on the file | readable |
| Whole machine taken | unlocks, and gives away every host (see Security model) | boots its own root only, with its containers | stays locked | unlocks | readable |
| Weak spot | anyone booting the Pi can read the OTP; BOOT is not authenticated (below) | resetting a discrete TPM chip while it runs; `unlock` after a changed BOOT (below) | BOOT is not authenticated (below) | — | nothing is encrypted |

- Every keyed disk also opens with its derived LUKS key, HKDF-SHA256 of the client key per host
  name (added by `sync` and `regenerate`, replaced by `rotate`).
  `infra <host> recovery-key` prints it, e.g. to open an `otp` disk whose Pi died:
  `cryptsetup open /dev/sdX2 data` on another machine. It changes with every `rotate`.
- `otp`: a random 256-bit key programmed into the OTP on first boot (irreversible, once per board).
  BOOT is not authenticated here either: whoever can write the disk, even briefly and with the Pi
  powered off, can replace the initramfs with one that keeps or sends out the OTP key (or anything
  on the unlocked disk) at the next boot, which then looks normal.
- `remote`: the initramfs gets an address (DHCP and host.toml's `ip`) and the time (plain NTP,
  for the relays' certificates on boards without a clock), and runs infra (reachable through the
  relays too, so behind NAT as well) with a separate boot key (derived from the client key, like the host key). `infra <host> unlock` sends
  the derived LUKS key, so it works anywhere the client key is; also at install, where it
  formats the volume (with the install key until the first `sync`). The boot key sits unencrypted on BOOT, so someone with a
  copy of BOOT (a snapshot or backup will do) can pose as the initramfs and catch the key at the next
  `unlock`: through the relays, from anywhere, with no position on the network path needed.
  Nor is anything else on BOOT authenticated (no Secure Boot or TPM): whoever can write the disk,
  such as the VPS provider, can replace the initramfs and catch the key at the next `unlock`,
  without touching the network.
- `tpm`: `remote`, plus the TPM. After a remote unlock, the initramfs has the TPM seal the key
  to the PCRs of that boot: firmware (0), boot loader and kernel (4), Secure Boot state (7),
  initramfs and kernel command line (9, measured by the kernel's EFI stub; 12, by systemd-boot), in
  BOOT's `r<root>/tpm.*`. Roots infra stages itself (`regenerate`, `copy-bin`, `rotate`, the
  `sync` after install) need no `unlock`: at every boot the host replays the TPM's event log and
  finds the measurements of systemd-boot, the kernel, the initramfs and the command line
  (`src/pcr.rs`), and `boot stage` seals the LUKS key (kept in `/data/state/luks`) to the PCRs the
  new files will give. A firmware update, or an event log infra does not understand (it says so at
  boot), still ends in one `unlock` and a new seal.
  Once unlocked, the initramfs extends PCR 9, so the running root cannot unseal the key. Booting
  anything else, or a changed initramfs or command line, gets nothing from the TPM, so an `unlock`
  you did not expect (no firmware update) may be a changed BOOT waiting to catch the key, as with
  `remote`. The boot key is in the TPM too (sealed by `boot stage`, to no PCRs), not in the
  initramfs, so posing as the initramfs takes the machine itself, not a copy of BOOT. The keys
  cross the TPM's bus encrypted (sessions salted with the TPM's storage key, whose name, kept in
  `r<root>/*.name`, a chip posing as the TPM cannot match), so a probe on the bus gets nothing. A chip between the TPM and the board can still feed the TPM the measurements of a
  normal boot while a changed BOOT runs, and so get the key, as can resetting a discrete TPM chip
  while the root runs and replaying the measurements. Neither works on a firmware TPM (Intel
  PTT), which has no bus. host.toml `packages` must list `tpm2-tools` and `tpm2-tss-tcti-device`.
- `file:<path>`: nothing is mounted for it (e.g. QEMU fw_cfg).

### Platform status

- **Pi 4 (`boot = "rpi"`)**: complete. Trial boots use the firmware's `tryboot`.
- **Pi 5 (`boot = "rpi"`)**: untested. BOOT also gets the Pi 5 device trees (`bcm2712-*`), and
  `linux-rpi` has its drivers built in, but no Pi 5 has booted it. `tryboot` and the OTP key
  (`infra.key=otp`) work the same way on a Pi 5. Pi 3 and older are not supported: they have no
  EEPROM bootloader (no `tryboot`) and no OTP private key.
- **x86 (`boot = "efi"`)**: BOOT is the EFI system partition, booted by systemd-boot (host.toml
  `packages` must list `systemd-boot`; for a VM also `linux-firmware-none`, or `linux-lts` pulls in
  all firmware). Trial boots use its boot counting: a staged root's entry
  (`loader/entries/r<id>+1.conf`) is booted once and, unless infra commits it, marked bad, so the
  root before it boots again. Tested in QEMU (OVMF), including a failed trial. Unlock: `remote`
  or `tpm`.

## Day to day

`infra <host|all> <command> [args]`, or `infra <command>` for the ones without a host. Unique
prefixes work for hosts, commands and containers (`infra o rest tail`).

**In the repo** (they read declarations, `os/` or `secrets.toml`; with the repo only on vps1, run
them in its cnc):

| Command | What it does |
|---|---|
| `plan [containers]` | Show what `apply` would change |
| `apply [containers]` | Upload declarations + encrypted secrets.toml; create, recreate, start or remove containers to match |
| `build <containers> [--no-cache]` | Rebuild local images and recreate their containers; `--no-cache` rebuilds every layer (e.g. `build cnc --no-cache`) |
| `regenerate [--infra-bin <path>]` | Build a fresh root (packages, kernel, initramfs); the next reboot tries it once |
| `install [--infra-bin <path>]` | Build `out/<host>/disk.img` locally |
| `infra secrets [encrypt \| set <section.enc_x>]` | Edit `secrets.toml` (see Secrets) |
| `infra update [images] [--check] [--breaking]` | Pin images to the newest tag of the same shape (see Containers) |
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
| `copy-bin <path>` | Replace the host's infra binary (the daemon restarts); packages, kernel included, change only with `regenerate` |
| `reboot` | Graceful: containers stopped, /data remounted read-only, staged root tried once |
| `prune` | Remove unused images and build cache |
| `sync` | Send the host its keys, and the client key + host addresses to its cnc |
| `unlock` | Send the derived LUKS key to a `remote` or `tpm` host waiting in its initramfs (other commands say when it is) |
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
(see `shared/cnc/files/vimrc` and `.config/nvim/lua/opts.lua`). Saving encrypts every `enc_*` value (a string set as `enc_x = "..."` at the start
of a line, directly in a `[section]`) on its own, with ChaCha20-Poly1305 under a key derived
from the client key, bound to its `section.key`; one written any other way is refused, so it never
stays plain text. Declarations use `enc_x` as `{{ section.x }}`, which marks what uses it as secret;
`{{ host.x }}` is the host's own section, and `{{ host.hostname }}` the host's name (its folder's).
For scripts and agents, which should not read secrets: `infra secrets encrypt` encrypts the plain
`enc_*` values of a secrets.toml edited directly, and `infra secrets set section.enc_x` sets one
from stdin (`openssl rand -hex 32 | infra secrets set vps1.enc_x`). `plan`, `apply` and `build`
first render the host's declarations locally against the encrypted file (nothing is decrypted), so
an undefined `{{ section.x }}`, another host's section (a host uses only `[shared]` and its own)
or an unencrypted `enc_*` value stops them before anything is uploaded.
Values you did not change keep their ciphertext, so diffs show what changed. Hosts get the
secrets key with `sync`, `regenerate` and `rotate` (`/data/state/secrets-key`), and with each apply only
`[shared]`'s and their own section's encrypted values. A cnc has the client key, so `infra secrets` works there too.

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

A declaration's keys are infra's (`image`, `build`, `from`, `packages`, `rootless` (true unless set to false), `volume`, `env-file`,
`secret`, `pre`, `after`, `cmd`, `file-owner`, `check-updates`, `include`) or
podman flags (`network = "host"`, `tty = true`, ...). A declaration is `<name>.cont.toml`;
`include = "../../shared/cnc/cnc.toml"` (or a list) takes another file's keys as if written in
the declaration (paths stay relative to the declaration); the declaration's own keys, and later
includes' keys, replace earlier ones, except lists (`volume`, `secret`, `pre`, `packages`, ...),
which add up, included ones first, and tables (`sysctl`, `from`, ...), whose keys merge the same
way. Command lines (`cmd`, `entrypoint`) are replaced.
host.toml includes pieces the same way (`shared/hosts.toml`). `after` waits for a dependency to run and, with a `health-cmd`, to be healthy
(tailscale-client's: its tailnet address is up). Volumes: `name:/dst` → `/data/volumes/name`,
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
`sysctl = { "net.ipv4.ip_unprivileged_port_start" = 53 }` in host.toml (then `regenerate`).
GPU render nodes (`/dev/dri/renderD*`) are root's only; a rootless container that uses the GPU
gives them to the rootless user's group in its `pre` (homelab's stremio-server).

Every CNC starts with `shared/cnc/cnc-x86.toml` (Arch) or `cnc-arm.toml` (Alpine), then
`cnc.toml` installs the host's `packages` (from the repos or, on Arch, the AUR) and `http-server`.
Optional tools follow. `cnc-home.toml` preinstalls Neovim plugins from its config and copies the rest
of the home files, SSH config, and scripts last, so editing them can reuse the install layers.
A CNC mounts only the volumes its declaration lists (for homelab, the music ones its scripts use).

The CNC scripts are installed in `/usr/local/bin`. Pi, Playwright CLI, and `http-server` use pnpm's
user bin directory, `~/.local/share/pnpm/bin`. The `http` and `https` helpers run `http-server` with sudo.
Homelab's and vps1's CNCs include `shared/cnc/cnc-pi.toml`, which installs the pinned Pi release.
The shared home files provide `~/.config/pi` in the image. At startup, the managed paths in
`/data/pi` are linked to that config. `infra <host> reset cnc` restores the image's config. Use
`infra <host> apply cnc` to build with changes from the repo. Pi keeps its logins, sessions, and packages in `/data/pi`.
Logins: `/login openai-codex` in pi for ChatGPT, `/login` → Google Antigravity (ACP) for Antigravity, which only gets its
web tools and uses pi's for the rest. The footer shows the active provider's remaining 5-hour and
7-day quota, and it notifies `NTFY_URL` (vps1's `omp` topic) when it waits for you or is done.
It starts with `gpt-6.2-sol` at medium effort and compacts at 250k tokens (Antigravity at 400k). `extensions/` there has its own
tools and `settings.json` pins the packages: `oppi.ts` (bash, edit and argument handling adapted from
huggingface/oppi, whose revision it names), `ask-user.ts`, pi-subagents and pi-web-access (searches with the ChatGPT
subscription, then Exa). `/ntfy-test` checks notifications, whose token is `shared.ntfy_token`
(`NTFY_TOKEN` overrides it). The vps1 CNC includes `playwright-cli` and Chromium. Enable the Pi skill
in each project that uses it, for example `/data/blog`. Remove any old `.pi/skills/playwright-cli` symlink
before installing the skill.

```sh
cd /data/blog
playwright-cli install --skills=agents
```

Start Pi and run Playwright from the project root. Playwright reads that project's
`.playwright/cli.config.json`. To use the image's Chromium, set `browser.launchOptions.executablePath`
to `/usr/bin/chromium`.

`build = [dirs]` merges the directories into one build context with a `Containerfile` at its
root, or `containerfile = '''...'''` writes it there (on its own it builds from an empty context); a list's pieces, which includes add up, are joined
in include order. Base images go in the declaration as build arguments: `from = { BASE = "alpine:3.24@sha256:..." }`
with `ARG BASE` / `FROM $BASE` in the Containerfile (one argument per `FROM` of a multi-stage build).
`packages = [...]` is the build argument `PACKAGES` (the names, space-separated). Both `from` and
`packages` affect the image build hash.

`infra local watch` (kept running by init) checks every minute: it runs health checks (podman
runs none by itself without systemd), starts containers that stopped by themselves (not those
stopped with `stop`; at most once a minute, so a crash loop is slowed down) and, when one has
been down or unhealthy for 10 minutes, sends an alert, and another when it is back. Where to is
host.toml's `[notify]` table (`shared/hosts.toml`, rendered by the host with secrets.toml
values at every apply and boot): `ntfy = "http(s)://host/topic"` (with `ntfy_token = "tk_..."` if the server wants one),
and/or email over SMTP with TLS (`[notify.email]`: `smtp = "smtps://host"`, `user`, `password`, `from`,
`to`; `from` may be `Name <address>`), used when ntfy fails or is not set. infra sends them itself (no container, no curl);
`infra <host> notify [text]` sends a test each way.

Images are pinned by digest: `image = "repo:1.2.3@sha256:..."`, and so are `from` images.
`infra update [names] [--check]` (in the repo, for every host at once) moves each to the newest
tag of the same shape (`5.3` → `5.4`, never `5.4.1`; `v1.2.3` → `v1.2.4`; `1.2-alpine` →
`1.3-alpine`; a tag like `latest` only gets a new digest) and pins its digest; `--check` only
lists the changes. Then `apply` to the hosts. A breaking change, as semver has it (`2.11` → `3.0`,
`0.2` → `0.3`, `16` → `17`), is only reported (`caddy 2.11.9 (unchanged) · 3.0.0 is out`) unless
`--breaking` is given. `check-updates = "digest"` keeps the tag (only its
digest moves) and reports newer ones (`tinyauth v5-distroless (unchanged) · v6-distroless is
out`): for images whose upgrades are planned by hand. `check-updates = false` leaves a
declaration alone.

## Security model

- API: iroh (QUIC with TLS 1.3). A host's Ed25519 key is HKDF-SHA256 of its key file; a client
  makes a new one for each run (clients sharing the client key would otherwise share an endpoint
  id, and a relay keeps only the newest connection of one). A client dials a host by its key, at host.toml's `address` hints and through the relays, with hole
  punching, so no port needs forwarding. No address lookup service is used: nothing is published.
  Relays forward only ciphertext, but see endpoint ids, IP addresses and traffic timing. Each
  connection must have negotiated X25519MLKEM768 (both ends check), so recorded sessions stay
  sealed against a quantum computer (n0's relays offer only X25519, which is fine for the
  connections to them: they carry ciphertext). Ed25519 is not post-quantum, so both sides prove
  their keys over the connection's TLS exporter: the host with an HMAC under a pre-shared key
  (HKDF-SHA256 of the host key), the client with an ML-DSA-44 signature, and the client sends
  nothing else before the host's proof. A man in the middle has two connections with two
  exporters, so neither proof gets through it, even with a quantum computer. A stolen host key
  lets its holder pose as that host (from anywhere: it waits at the relays like the host), never
  run commands on it; but posing as the host, it gets
  what clients send: the client key with the next `sync`. The host's key (and its initramfs's) is
  HKDF-SHA256 of the client key per host name, so clients recompute it and pin nothing; install
  images hold another one (see New host). A host's `/etc/infra/clients` holds each trusted client
  key's name and ML-DSA-44 public key. Anyone who reaches the port can finish a QUIC handshake
  and send a signature; an untrusted one is then dropped without a word or a log line. Up to
  1024 connections may be in their handshake (5 seconds at most); a new one is always let in and,
  past that, ends the oldest handshake it counts against: its source's (4 per IPv4
  address, IPv6 /48 or relayed endpoint id), the relayed ones' (half at most) or anyone's. A
  client's handshake takes well under a second and a flood's stall 5, so a flood keeps clients out
  only by sending over 1024 new connections during each of their handshakes (about 10 Mbit/s of
  QUIC Initials), and never gets in. Sessions are not limited: they hold the client key, which can
  do anything anyway; `status` lists them.
- Relays (`~/.config/infra/relays`, see Client setup): hosts get the list with `sync`, `install` and
  `regenerate` (as `/etc/infra/relays` in every root and a remote-unlock initramfs), their cncs
  with `sync`. A host waits at the closest relay; clients try them all.
- Time comes over NTS (chrony), not plain NTP.
- Host keys come with `sync`, every `regenerate` and `rotate` (which write `/data/state/identity`;
  the daemon restarts with it once no session is open; `status` says when it waits for one). They change only with the client key: during a
  rotation clients also accept those derived from `key.old`. A leaked host key is replaced by
  replacing the client key (`infra rotate`).
- `/data/state` (host identity, secrets key) and `/data/infra` (cnc keys) are root-only directories;
  rootless containers run as uid 990 (not 1000, the cnc user's). Back up `/data/volumes`: the rest
  comes back with `sync` and `regenerate`, and the cnc's sshd host key is in secrets.toml.
- Secrets are decrypted on the host into tmpfs, only the values a container references.
- Every host holds the client key (`sync`, for its cnc) and the secrets key. Root on any one host, or
  physical possession of an `otp` host (it unlocks itself; a `tpm` host whose discrete TPM chip can be reset), therefore means root on every host,
  every secret in `secrets.toml` and the LUKS keys of `remote` and `tpm` hosts (derived from the client key).
