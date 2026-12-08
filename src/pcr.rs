// infra.key=tpm: predicts the PCRs a staged root boots with, so `boot stage` can seal the LUKS key
// to them before that root ever runs (see the README's `tpm`). At boot, `calibrate` replays this
// boot's TPM event log, checks it against the TPM's PCRs and finds the events that measured
// systemd-boot and the kernel (4: Authenticode hashes, by the firmware), the initramfs and the
// command line (9: the kernel's EFI stub; 12: systemd-boot). Everything else stays as it was
// measured (firmware, its settings, Secure Boot state). `predict` replays it with another root's
// files in their place. A log it does not understand gives no prediction, never a wrong one that
// looks right: that root's first boot then waits for `unlock`, as without one.
use crate::Result;

/// The sealing policy's PCRs, in order (boot's PCRS).
const PCRS: [u32; 5] = [0, 4, 7, 9, 12];
const LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";
const EV_NO_ACTION: u32 = 3;
const SHA256: u16 = 0x000b;

/// What an event measured: one of the boot files (with how its bytes were hashed), or a constant.
#[derive(Clone, Copy, PartialEq)]
enum Role {
    Efi,
    Kernel,
    Initrd,
    /// The initramfs padded to 4 bytes, as systemd-boot hands it over.
    Initrd4,
    /// The command line: UTF-16 or UTF-8, with or without its terminating NUL.
    Cmdline(bool, bool),
}

const ROLES: [(Role, &str); 8] = [
    (Role::Efi, "efi"),
    (Role::Kernel, "kernel"),
    (Role::Initrd, "initrd"),
    (Role::Initrd4, "initrd4"),
    (Role::Cmdline(true, true), "cmdline-u16z"),
    (Role::Cmdline(true, false), "cmdline-u16"),
    (Role::Cmdline(false, true), "cmdline-u8z"),
    (Role::Cmdline(false, false), "cmdline-u8"),
];

struct Files {
    efi: Vec<u8>,
    kernel: Vec<u8>,
    initrd: Vec<u8>,
    cmdline: String,
}

impl Files {
    /// <efi> <kernel> <initrd>, booted with `cmdline`.
    fn read(args: &[String], cmdline: String) -> Result<Files> {
        let [efi, kernel, initrd] = args else { return Err("expected <efi> <kernel> <initrd>".into()) };
        let read = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
        Ok(Files { efi: read(efi)?, kernel: read(kernel)?, initrd: read(initrd)?, cmdline })
    }

    fn digest(&self, role: Role) -> Result<[u8; 32]> {
        Ok(match role {
            Role::Efi => authenticode(&self.efi)?,
            Role::Kernel => authenticode(&self.kernel)?,
            Role::Initrd => sha256(&self.initrd),
            Role::Initrd4 => sha256(&[&self.initrd[..], &[0; 3][..self.initrd.len().wrapping_neg() % 4]].concat()),
            Role::Cmdline(utf16, nul) => {
                let text = if nul { format!("{}\0", self.cmdline) } else { self.cmdline.clone() };
                if utf16 { sha256(&text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>()) } else { sha256(text.as_bytes()) }
            }
        })
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    crate::net::sha256(&[data])
}

fn extend(pcr: &mut [u8; 32], digest: &[u8; 32]) {
    *pcr = crate::net::sha256(&[pcr, digest]);
}

/// The PE image hash firmware measures (Authenticode): the headers without the checksum and the
/// certificate table entry, the sections in file order, then what follows them but the signatures.
fn authenticode(pe: &[u8]) -> Result<[u8; 32]> {
    let at = |o: usize, n: usize| pe.get(o..o + n).ok_or("not a PE image");
    let u16_at = |o| Ok::<_, &str>(u16::from_le_bytes(at(o, 2)?.try_into().unwrap()) as usize);
    let u32_at = |o| Ok::<_, &str>(u32::from_le_bytes(at(o, 4)?.try_into().unwrap()) as usize);
    let coff = u32_at(0x3c)?;
    if at(coff, 4)? != b"PE\0\0" {
        return Err("not a PE image".into());
    }
    let (sections, opt_size, opt) = (u16_at(coff + 6)?, u16_at(coff + 20)?, coff + 24);
    let dirs = opt + match u16_at(opt)? { 0x10b => 96, 0x20b => 112, _ => return Err("not a PE image".into()) };
    let (checksum, cert, headers) = (opt + 64, dirs + 4 * 8, u32_at(opt + 60)?);
    let has_cert = u32_at(dirs - 4)? > 4;
    let cert_size = if has_cert { u32_at(cert + 4)? } else { 0 };
    let mut c = ring::digest::Context::new(&ring::digest::SHA256);
    c.update(at(0, checksum)?);
    if has_cert {
        c.update(at(checksum + 4, cert - checksum - 4)?);
        c.update(at(cert + 8, headers.checked_sub(cert + 8).ok_or("not a PE image")?)?);
    } else {
        c.update(at(checksum + 4, headers.checked_sub(checksum + 4).ok_or("not a PE image")?)?);
    }
    let mut raw = (0..sections).map(|i| Ok((u32_at(opt + opt_size + 40 * i + 20)?, u32_at(opt + opt_size + 40 * i + 16)?))).collect::<Result<Vec<_>>>()?;
    raw.retain(|s| s.1 > 0);
    raw.sort();
    let mut hashed = headers;
    for (offset, size) in raw {
        c.update(at(offset, size)?);
        hashed += size;
    }
    if pe.len() > hashed + cert_size {
        c.update(&pe[hashed..pe.len() - cert_size]);
    }
    Ok(c.finish().as_ref().try_into().unwrap())
}

/// The events of the policy's PCRs in a TCG2 (crypto agile) event log: (PCR, SHA-256 digest), and
/// PCR 0's start value (the firmware's startup locality).
fn events(mut log: &[u8]) -> Result<(u8, Vec<(u32, [u8; 32])>)> {
    fn take<'a>(log: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        let (s, rest) = log.split_at_checked(n).ok_or("the TPM event log is cut short")?;
        *log = rest;
        Ok(s)
    }
    let u32_of = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    // The first event (SHA-1 format) holds the Spec ID event: the banks and their digest sizes.
    take(&mut log, 28)?;
    let size = u32_of(take(&mut log, 4)?) as usize;
    let spec = take(&mut log, size)?;
    if spec.get(..16) != Some(b"Spec ID Event03\0") {
        return Err("the TPM event log is not in the TCG2 format".into());
    }
    let banks = u32_of(spec.get(24..28).ok_or("bad Spec ID event")?) as usize;
    let sizes: Vec<(u16, usize)> = (0..banks)
        .map(|i| spec.get(28 + 4 * i..32 + 4 * i).map(|b| (u16::from_le_bytes([b[0], b[1]]), u16::from_le_bytes([b[2], b[3]]) as usize)))
        .collect::<Option<_>>()
        .ok_or("bad Spec ID event")?;
    let (mut locality, mut out) = (0, vec![]);
    while !log.is_empty() {
        let (pcr, kind) = (u32_of(take(&mut log, 4)?), u32_of(take(&mut log, 4)?));
        let mut sha = None;
        for _ in 0..u32_of(take(&mut log, 4)?) {
            let alg = u16::from_le_bytes(take(&mut log, 2)?.try_into().unwrap());
            let n = sizes.iter().find(|s| s.0 == alg).ok_or("unknown digest in the TPM event log")?.1;
            let d = take(&mut log, n)?;
            if alg == SHA256 {
                sha = Some(<[u8; 32]>::try_from(d)?);
            }
        }
        let size = u32_of(take(&mut log, 4)?) as usize;
        let data = take(&mut log, size)?;
        if kind == EV_NO_ACTION {
            if pcr == 0 && data.len() == 17 && data.starts_with(b"StartupLocality\0") {
                locality = data[16];
            }
        } else if PCRS.contains(&pcr) {
            out.push((pcr, sha.ok_or("the TPM event log has no SHA-256 digests")?));
        }
    }
    Ok((locality, out))
}

/// The PCRs of PCRS after `events`, PCR 0 starting from `locality`.
fn replay(locality: u8, events: &[(u32, [u8; 32])]) -> Vec<[u8; 32]> {
    let mut pcrs = vec![[0; 32]; PCRS.len()];
    pcrs[0][31] = locality;
    for (pcr, d) in events {
        extend(&mut pcrs[PCRS.iter().position(|p| p == pcr).unwrap()], d);
    }
    pcrs
}

/// `infra local pcrs calibrate <pcr values> <efi> <kernel> <initrd> <options> <root>` (this boot's
/// files and boot entry options; the values as `tpm2 pcrread -o` writes them) prints the template
/// `predict` takes; `infra local pcrs predict <template> <efi> <kernel> <initrd> <options> <root>`
/// writes the PCR values that boot will have to stdout, as `tpm2 createpolicy -f` takes them.
/// systemd-boot puts more before an entry's options (initrd=\r<root>\initramfs): the template
/// keeps that, with the root's id left out, from this boot's /proc/cmdline.
pub fn main(args: &[String]) -> Result<()> {
    let dir = |root: &str| format!("\\r{root}\\");
    match args.first().map(String::as_str) {
        Some("calibrate") if args.len() == 7 => {
            let (locality, events) = events(&std::fs::read(LOG).map_err(|e| format!("{LOG}: {e}"))?)?;
            let current = std::fs::read(&args[1])?;
            let want = replay(locality, &events);
            // init extends PCR 9 once after unlocking (tpm_done); the event log does not show that.
            let mut done = want[3];
            extend(&mut done, &[0; 32]);
            if current.len() != 32 * PCRS.len() || !(0..PCRS.len()).all(|i| current[32 * i..32 * i + 32] == want[i] || (i == 3 && current[96..128] == done)) {
                return Err("the TPM event log does not add up to the TPM's PCRs".into());
            }
            let cmdline = std::fs::read_to_string("/proc/cmdline")?.trim_end().to_string();
            let prefix = cmdline.strip_suffix(args[5].as_str()).ok_or("/proc/cmdline does not end in the boot entry's options")?;
            let files = Files::read(&args[2..5], cmdline.clone())?;
            let known: Vec<_> = ROLES.iter().map(|(r, name)| Ok((files.digest(*r)?, *name))).collect::<Result<_>>()?;
            let mut out = format!("locality {locality}\nprefix {}\n", prefix.replace(&dir(&args[6]), &dir("{root}")));
            for (pcr, d) in &events {
                let what = known.iter().find(|k| k.0 == *d).map_or_else(|| crate::net::hex(d), |k| k.1.to_string());
                out += &format!("{pcr} {what}\n");
            }
            // Each file must have been found: one measured in a way not known here would be taken
            // for a constant, and the prediction would be wrong.
            for need in ["efi", "kernel", "initrd", "cmdline"] {
                if !out.lines().any(|l| l.split_once(' ').is_some_and(|(_, w)| w.starts_with(need))) {
                    return Err(format!("the TPM event log has no measurement of the {need} known to infra").into());
                }
            }
            print!("{out}");
            Ok(())
        }
        Some("predict") if args.len() == 7 => {
            let template = std::fs::read_to_string(&args[1])?;
            let mut lines = template.lines();
            let locality = lines.next().and_then(|l| l.strip_prefix("locality ")).ok_or("bad template")?.parse()?;
            let prefix = lines.next().and_then(|l| l.strip_prefix("prefix ")).ok_or("bad template")?;
            let files = Files::read(&args[2..5], prefix.replace(&dir("{root}"), &dir(&args[6])) + &args[5])?;
            let events = lines.map(|l| {
                let (pcr, what) = l.split_once(' ').ok_or("bad template")?;
                let d = match ROLES.iter().find(|r| r.1 == what) {
                    Some((role, _)) => files.digest(*role)?,
                    None => crate::net::unhex(what)?.try_into().map_err(|_| "bad template")?,
                };
                Ok((pcr.parse()?, d))
            }).collect::<Result<Vec<_>>>()?;
            std::io::Write::write_all(&mut std::io::stdout(), &replay(locality, &events).concat())?;
            Ok(())
        }
        _ => Err("usage: infra local pcrs calibrate <pcr values> | predict <template>, then <efi> <kernel> <initrd> <options> <root>".into()),
    }
}
