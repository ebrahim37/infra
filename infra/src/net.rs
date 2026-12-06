// Management channel: Noise XK (Noise_XKpsk1+psk2_25519_ChaChaPoly_SHA256, see Noise) between keys
// both sides know in advance: the client's is in the host's root, the host's is derived from the
// client's. Like WireGuard, the client's first message ends in a mac1 (see mac1) the host checks
// before anything else. The client proves its key only in the third message, after the host's fresh
// ephemeral key, so a replayed first message can never become a session (as with SSH, nothing
// recorded can be replayed). Two pre-shared keys make it post-quantum: psk1 is derived from the host
// key (see psk), and psk2 is an ML-KEM-768 shared secret: the first message carries the client's
// ephemeral ML-KEM key, and the host sends its ciphertext in the clear (hashed into the handshake)
// before its reply. So recorded sessions stay secret against a quantum computer even once the host
// key leaks (as X25519 alone keeps them against anyone else). The client's last message also carries
// an ML-DSA-44 signature of the handshake, so posing as a client takes its key even with a quantum
// computer and the host key (as SSH's mldsa44-ed25519 keys do). After the handshake, every request is "run this argv", in frames of
// [kind: u8][payload], each sealed with the next nonce of its direction, sent as [len: u16 BE][ciphertext].
// Host-side operations are `infra local ...` argvs.
use crate::Result;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::agreement::{PrivateKey, UnparsedPublicKey, X25519};
use ring::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use ring::signature::{KeyPair, PqdsaKeyPair, ML_DSA_44, ML_DSA_44_SIGNING};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::collections::HashMap;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

pub const PORT: u16 = 7350;
const REQ: u8 = 0;
const STDIN: u8 = 1;
const STDOUT: u8 = 1;
const STDERR: u8 = 2;
const EXIT: u8 = 3;
const EOF: u8 = 4;
/// A frame's payload: a frame holds at most 65535 bytes, with its 16-byte tag and the kind.
const MAX_FRAME: usize = 65535 - 16 - 1;
const NOISE: &str = "Noise_XKpsk1+psk2_25519_ChaChaPoly_SHA256";
/// ML-KEM-768's encapsulation key and ciphertext.
const KEM_KEY: usize = 1184;
const KEM_CT: usize = 1088;
/// The client's first message (e, es, psk, with its ML-KEM key as the payload; then mac1), the
/// host's reply (the ML-KEM ciphertext; then e, ee, psk) and the client's last message (s, se, with
/// its ML-DSA-44 signature as the payload).
const HELLO_NOISE: usize = 32 + KEM_KEY + 16;
const HELLO: usize = HELLO_NOISE + 32;
const REPLY: usize = KEM_CT + 32 + 16;
const SIG: usize = 2420;
const FINISH: usize = 48 + SIG + 16;

#[derive(Serialize, Deserialize)]
pub struct Request {
    pub argv: Vec<String>,
    pub tty: Option<(u16, u16)>,
    pub env: Vec<(String, String)>,
}

impl Request {
    /// A request without a terminal or extra environment.
    pub fn plain(argv: &[&str]) -> Request {
        Request { argv: argv.iter().map(|a| a.to_string()).collect(), tty: None, env: vec![] }
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid hex".into());
    }
    Ok((0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect())
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b).unwrap();
    b
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut c = ring::digest::Context::new(&ring::digest::SHA256);
    parts.iter().for_each(|p| c.update(p));
    c.finish().as_ref().try_into().unwrap()
}

/// Generates a new private key (32 random bytes, hex encoded) and returns it with its public key.
pub fn keygen() -> (String, String) {
    let key = hex(&random::<32>());
    let public = public_key(&key).unwrap();
    (key, public)
}

/// HKDF-SHA256 of the client key for `info`. Whoever holds the client key can recompute the
/// result, so the keys made this way need no storage or pinning of their own; it is one-way, so
/// a host holding them learns nothing about the client key.
fn derive(private_hex: &str, info: &str) -> Result<[u8; 32]> {
    // Extract with an empty salt, then the first block of expand.
    Ok(hmac(&hmac(&[], &[&unhex(private_hex)?]), &[info.as_bytes(), &[1]]))
}

/// The LUKS key of `host`'s disk (the only one of a remote host, the recovery key of an otp one).
pub fn luks_key(private_hex: &str, host: &str) -> Result<String> {
    Ok(hex(&derive(private_hex, &format!("infra luks v1 {host}"))?))
}

/// The key of secrets.toml (see secrets.rs), the same for every host.
pub fn secrets_key(private_hex: &str) -> Result<String> {
    Ok(hex(&derive(private_hex, "infra secrets v1")?))
}

/// The private key of a host (`kind` "host") or of its initramfs ("boot", for infra.key=remote).
pub fn host_key(private_hex: &str, host: &str, kind: &str) -> Result<String> {
    Ok(hex(&derive(private_hex, &format!("infra {kind} v1 {host}"))?))
}

/// The X25519 key of a key file, derived like every other key made from it.
fn dh_key(private_hex: &str) -> Result<PrivateKey> {
    Ok(PrivateKey::from_private_key(&X25519, &derive(private_hex, "infra x25519 v1")?).map_err(|_| "invalid key")?)
}

pub fn public_key(private_hex: &str) -> Result<String> {
    Ok(hex(dh_key(private_hex)?.compute_public_key()?.as_ref()))
}

/// The ML-DSA-44 key of a key file, which clients sign the handshake with.
fn sig_key(private_hex: &str) -> Result<PqdsaKeyPair> {
    Ok(PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &derive(private_hex, "infra mldsa44 v1")?).map_err(|_| "invalid key")?)
}

/// A client key's line in a host's /etc/infra/clients: its X25519 and ML-DSA-44 public keys.
pub fn client_line(private_hex: &str) -> Result<String> {
    Ok(format!("{} {}", public_key(private_hex)?, hex(sig_key(private_hex)?.public_key().as_ref())))
}

/// What a client signs: the handshake hash after its last DH, which covers everything sent so far.
fn signed(h: &[u8; 32]) -> Vec<u8> {
    [&b"infra client v1 "[..], h].concat()
}

fn dh(me: &PrivateKey, peer: &[u8]) -> Result<[u8; 32]> {
    Ok(ring::agreement::agree(me, UnparsedPublicKey::new(&X25519, peer), "key exchange failed", |k| Ok(k.try_into().unwrap()))?)
}

/// psk1, mixed into the handshake with the host key `private_hex`, so that neither side can be faked
/// by breaking X25519 (as a quantum computer could).
fn psk(private_hex: &str) -> Result<[u8; 32]> {
    derive(private_hex, "infra psk v1")
}

/// WireGuard's mac1: a keyed hash of the first message under the host's public key. Only clients
/// know that key (it is derived from the client key), so a stranger's connection is dropped after
/// this one hash, before any curve arithmetic.
fn mac1_key(host_public: &[u8]) -> ring::hmac::Key {
    ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[b"infra mac1 v1 ", host_public].concat())
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut c = ring::hmac::Context::with_key(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key));
    parts.iter().for_each(|p| c.update(p));
    c.sign().as_ref().try_into().unwrap()
}

/// Noise's HKDF: three outputs for `ikm` under the chaining key `ck`.
fn hkdf(ck: &[u8], ikm: &[u8]) -> [[u8; 32]; 3] {
    let t = hmac(ck, &[ikm]);
    let a = hmac(&t, &[&[1]]);
    let b = hmac(&t, &[&a, &[2]]);
    [a, b, hmac(&t, &[&b, &[3]])]
}

/// ChaCha20-Poly1305 with a 32-byte key (panics on any other length).
pub fn cipher(k: &[u8]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, k).unwrap())
}

fn nonce(n: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[4..].copy_from_slice(&n.to_le_bytes());
    Nonce::assume_unique_for_key(b)
}

/// Noise's CipherState: a key, and the nonce of its next message.
struct Cipher(LessSafeKey, u64);

impl Cipher {
    fn new(k: &[u8]) -> Cipher {
        Cipher(cipher(k), 0)
    }

    fn seal(&mut self, ad: &[u8], plain: &[u8]) -> Vec<u8> {
        let mut data = plain.to_vec();
        self.0.seal_in_place_append_tag(nonce(self.1), Aad::from(ad), &mut data).unwrap();
        self.1 += 1;
        data
    }

    fn open(&mut self, ad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let mut buf = data.to_vec();
        let plain = self.0.open_in_place(nonce(self.1), Aad::from(ad), &mut buf).ok()?.to_vec();
        self.1 += 1;
        Some(plain)
    }
}

/// Noise's symmetric state (the Noise spec, section 5.2) with SHA-256 and ChaCha20-Poly1305.
struct Noise {
    ck: [u8; 32],
    h: [u8; 32],
    k: Option<Cipher>,
}

impl Noise {
    /// Starts an XK handshake with the responder's static key `rs` (its pre-message).
    fn new(rs: &[u8]) -> Noise {
        // The protocol name is longer than a hash, so it is hashed; the prologue is empty.
        let h = sha256(&[NOISE.as_bytes()]);
        let mut s = Noise { ck: h, h, k: None };
        s.mix_hash(&[]);
        s.mix_hash(rs);
        s
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = sha256(&[&self.h, data]);
    }

    /// Noise's HKDF, its outputs into ck, and k (and with `psk` h too, as MixKeyAndHash).
    fn mix_key(&mut self, ikm: &[u8], psk: bool) {
        let [ck, b, c] = hkdf(&self.ck, ikm);
        self.ck = ck;
        let k = if psk {
            self.mix_hash(&b);
            c
        } else {
            b
        };
        self.k = Some(Cipher::new(&k));
    }

    /// The `e` token of a psk handshake: hashed, and mixed into the key.
    fn mix_e(&mut self, e: &[u8]) {
        self.mix_hash(e);
        self.mix_key(e, false);
    }

    /// A DH token (es, ee, se): our key `me` with the peer's public key.
    fn mix_dh(&mut self, me: &PrivateKey, peer: &[u8]) -> Result<()> {
        Ok(self.mix_key(&dh(me, peer)?, false))
    }

    /// psk2: the ML-KEM ciphertext, sent in the clear, is hashed (so the transcript covers every
    /// byte sent), then its shared secret is mixed in.
    fn mix_kem(&mut self, ct: &[u8], shared: &[u8]) {
        self.mix_hash(ct);
        self.mix_key(shared, true);
    }

    fn encrypt(&mut self, plain: &[u8]) -> Vec<u8> {
        let data = self.k.as_mut().unwrap().seal(&self.h, plain);
        self.mix_hash(&data);
        data
    }

    fn decrypt(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let plain = self.k.as_mut()?.open(&self.h, data)?;
        self.mix_hash(data);
        Some(plain)
    }

    /// The session's keys: initiator to responder, and back.
    fn split(&self) -> (Cipher, Cipher) {
        let [a, b, _] = hkdf(&self.ck, &[]);
        (Cipher::new(&a), Cipher::new(&b))
    }
}

/// Handshakes waiting at once, in all and per source (an IPv4 address or IPv6 /48); more are refused.
const WAITING: usize = 256;
const PER_SOURCE: usize = 4;

/// A host's key, with what is made from it (the client derives it too, see handshake).
struct Me {
    hex: String,
    dh: PrivateKey,
    public: Vec<u8>,
    psk: [u8; 32],
    mac1: ring::hmac::Key,
}

impl Me {
    fn new(hex: String) -> Result<Me> {
        let dh = dh_key(&hex)?;
        let public = dh.compute_public_key()?.as_ref().to_vec();
        Ok(Me { psk: psk(&hex)?, mac1: mac1_key(&public), dh, public, hex })
    }
}

/// Reads exactly `buf.len()` bytes before `deadline`.
fn read_by(tcp: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> Option<()> {
    let mut got = 0;
    while got < buf.len() {
        tcp.set_read_timeout(Some(deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?)).ok()?;
        got += tcp.read(&mut buf[got..]).ok().filter(|n| *n > 0)?;
    }
    Some(())
}

/// The host's side of the handshake, done within 5 seconds. The first message's mac1 must match,
/// and it is encrypted to the host's key, so it opens only here; the last one proves a trusted
/// client key (X25519 and ML-DSA-44). Returns the session's keys (to send, to receive) and that
/// client's X25519 key.
fn accept(tcp: &mut TcpStream, me: &Me, clients: &[(String, String)]) -> Option<(Cipher, Cipher, String)> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut hello = [0u8; HELLO];
    read_by(tcp, &mut hello, deadline)?;
    let (msg, mac1) = hello.split_at(HELLO_NOISE);
    ring::hmac::verify(&me.mac1, msg, mac1).ok()?;
    let (re, kem) = msg.split_at(32);
    let mut n = Noise::new(&me.public);
    n.mix_e(re);
    n.mix_dh(&me.dh, re).ok()?;
    n.mix_key(&me.psk, true);
    let (ct, shared) = EncapsulationKey::new(&ML_KEM_768, &n.decrypt(kem)?).ok()?.encapsulate().ok()?;
    let e = PrivateKey::generate(&X25519).ok()?;
    let e_pub = e.compute_public_key().ok()?;
    n.mix_e(e_pub.as_ref());
    n.mix_dh(&e, re).ok()?;
    n.mix_kem(ct.as_ref(), shared.as_ref());
    tcp.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
    tcp.write_all(&[ct.as_ref(), e_pub.as_ref(), &n.encrypt(&[])[..]].concat()).ok()?;
    let mut finish = [0u8; FINISH];
    read_by(tcp, &mut finish, deadline)?;
    let rs = n.decrypt(&finish[..48])?;
    n.mix_dh(&e, &rs).ok()?;
    let h = n.h;
    let sig = n.decrypt(&finish[48..])?;
    let (peer, sig_pub) = clients.iter().find(|(k, _)| unhex(k).is_ok_and(|k| k == rs))?;
    ring::signature::UnparsedPublicKey::new(&ML_DSA_44, unhex(sig_pub).ok()?).verify(&signed(&h), &sig).ok()?;
    tcp.set_read_timeout(None).ok()?;
    tcp.set_write_timeout(None).ok()?;
    let (recv, send) = n.split();
    Some((send, recv, peer.clone()))
}

/// One direction of a session.
struct Half {
    io: TcpStream,
    c: Cipher,
}

fn halves(tcp: TcpStream, send: Cipher, recv: Cipher) -> Result<(Half, Half)> {
    tcp.set_nodelay(true)?;
    Ok((Half { io: tcp.try_clone()?, c: recv }, Half { io: tcp, c: send }))
}

impl Half {
    fn read(&mut self) -> Result<(u8, Vec<u8>)> {
        let mut len = [0u8; 2];
        self.io.read_exact(&mut len)?;
        let mut msg = vec![0; u16::from_be_bytes(len) as usize];
        self.io.read_exact(&mut msg)?;
        let frame = self.c.open(&[], &msg).ok_or("bad frame")?;
        let (&kind, data) = frame.split_first().ok_or("empty frame")?;
        Ok((kind, data.to_vec()))
    }

    fn write(&mut self, kind: u8, data: &[u8]) -> Result<()> {
        if data.len() > MAX_FRAME {
            return Err("frame too large".into());
        }
        let msg = self.c.seal(&[], &[&[kind][..], data].concat());
        Ok(self.io.write_all(&[&(msg.len() as u16).to_be_bytes()[..], &msg].concat())?)
    }
}

/// Sends what `r` reads as `kind` frames, then EOF.
fn pump(mut r: impl Read + Send + 'static, kind: u8, tx: mpsc::SyncSender<(u8, Vec<u8>)>) {
    std::thread::spawn(move || {
        let mut buf = vec![0; 32 << 10];
        while let Ok(n @ 1..) = r.read(&mut buf) {
            if tx.send((kind, buf[..n].to_vec())).is_err() {
                return;
            }
        }
        let _ = tx.send((EOF, vec![]));
    });
}

fn set_winsize(fd: i32, (rows, cols): (u16, u16)) {
    let ws = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
    unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) };
}

/// A connection's place among the waiting ones (per source), given up once its handshake is over.
struct Stranger(Arc<Mutex<HashMap<u64, usize>>>, u64);

impl Drop for Stranger {
    fn drop(&mut self) {
        let mut waiting = self.0.lock().unwrap();
        let n = waiting.get_mut(&self.1).unwrap();
        *n -= 1;
        if *n == 0 {
            waiting.remove(&self.1);
        }
    }
}

/// Host side: listens on all IPv4/IPv6 addresses and runs authenticated requests, as the key in
/// `key_path`. Like the trusted client keys, it is read for each connection, so a new one (from
/// regenerate or rotate) takes effect at once.
pub fn daemon(key_path: String, port: u16) -> Result<()> {
    let listener = std::net::TcpListener::bind(("::", port))?;
    // Not the public key: it is the mac1 key, which lets its holder make the host do key exchanges.
    eprintln!("infra: listening on [::]:{port}");
    // Like OpenSSH's MaxStartups and PerSourceMaxStartups: until its handshake is done (within 5s),
    // a connection is a stranger, 4 at a time per source (an IPv4 address or an IPv6 /48, what one
    // site usually gets) and 256 in all. So one machine cannot lock clients out; many machines can,
    // as with SSH, and no daemon stops a flood that fills the network link. Authenticated sessions are
    // not limited: whoever holds the client key can run anything anyway.
    let waiting = Arc::new(Mutex::new(HashMap::new()));
    let mut me: Option<Arc<Me>> = None;
    for tcp in listener.incoming() {
        let Ok((addr, mut tcp)) = tcp.and_then(|t| Ok((t.peer_addr()?, t))) else {
            std::thread::sleep(Duration::from_millis(100)); // e.g. out of file descriptors
            continue;
        };
        let source = match addr.ip().to_canonical() {
            std::net::IpAddr::V4(a) => u32::from(a) as u64,
            std::net::IpAddr::V6(a) => (u128::from(a) >> 80) as u64 | 1 << 63,
        };
        {
            let mut w = waiting.lock().unwrap();
            if w.values().sum::<usize>() >= WAITING || w.get(&source).is_some_and(|n| *n >= PER_SOURCE) {
                continue;
            }
            *w.entry(source).or_default() += 1;
        }
        let stranger = Stranger(waiting.clone(), source);
        // Derived again only when the file changed.
        match crate::read_trimmed(&key_path) {
            Some(hex) if me.as_ref().is_some_and(|m| m.hex == hex) => {}
            Some(hex) => me = Me::new(hex).ok().map(Arc::new),
            None => me = None,
        }
        let Some(me) = me.clone() else { continue };
        // Out of threads: this connection is dropped, not the daemon.
        let _ = std::thread::Builder::new().spawn(move || {
            // The trusted client keys are part of the root (see os/build-root).
            let clients = std::fs::read_to_string("/etc/infra/clients").unwrap_or_default();
            let clients: Vec<(String, String)> = clients.lines().filter_map(|l| {
                let mut k = l.split_whitespace().map(String::from);
                Some((k.next()?, k.next()?))
            }).collect();
            let accepted = accept(&mut tcp, &me, &clients);
            drop(stranger);
            // Strangers are dropped without a word, and without a log line (scanners are many).
            let Some((send, recv, peer)) = accepted else { return };
            if let Err(e) = serve(tcp, send, recv, &peer) {
                eprintln!("infra: {addr}: {e}");
            }
        });
    }
    Ok(())
}

fn serve(tcp: TcpStream, send: Cipher, recv: Cipher, peer: &str) -> Result<()> {
    let (mut rd, mut wr) = halves(tcp, send, recv)?;
    rd.io.set_read_timeout(Some(Duration::from_secs(10)))?;
    let (kind, req) = rd.read()?;
    rd.io.set_read_timeout(None)?;
    if kind != REQ {
        return Err("expected request".into());
    }
    let req: Request = serde_json::from_slice(&req)?;
    if req.argv.is_empty() {
        return Err("empty argv".into());
    }
    eprintln!("infra: {} runs {:?}", &peer[..16], req.argv.first().unwrap());

    let mut cmd = std::process::Command::new(&req.argv[0]);
    cmd.args(&req.argv[1..]).envs(req.env.iter().cloned()).current_dir("/");
    // Output of the process (STDOUT, STDERR; EOF when one ends), and EXIT when the client is gone.
    let (tx, rx) = mpsc::sync_channel(16);
    let spawned = (|| -> std::io::Result<(_, Option<Box<dyn Write + Send>>)> { Ok(if let Some(size) = req.tty {
        let (mut master, mut slave) = (0, 0);
        if unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), std::ptr::null()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        set_winsize(master.as_raw_fd(), size);
        cmd.stdin(slave.try_clone()?).stdout(slave.try_clone()?).stderr(slave);
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                libc::ioctl(0, libc::TIOCSCTTY, 0);
                Ok(())
            });
        }
        let child = cmd.spawn()?;
        pump(std::fs::File::from(master.try_clone()?), STDOUT, tx.clone());
        (child, Some(Box::new(std::fs::File::from(master))))
    } else {
        use std::process::Stdio;
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        pump(child.stdout.take().unwrap(), STDOUT, tx.clone());
        pump(child.stderr.take().unwrap(), STDERR, tx.clone());
        let stdin = child.stdin.take().map(|s| Box::new(s) as _);
        (child, stdin)
    }) })();
    // Told to the client, which would otherwise take a closed connection for an untrusted key.
    let (mut child, mut stdin) = match spawned {
        Ok(s) => s,
        Err(e) => {
            wr.write(STDERR, format!("infra: {}: {e}\n", req.argv[0]).as_bytes())?;
            return wr.write(EXIT, &127i32.to_be_bytes());
        }
    };
    // Closes our copies of the terminal's other end, so its output ends when the process does.
    drop(cmd);
    let mut open = if req.tty.is_some() { 1 } else { 2 };
    std::thread::spawn(move || {
        loop {
            match rd.read() {
                // A process that stops reading (e.g. exits on an error) just gets no more input;
                // its output and exit code still reach the client.
                Ok((STDIN, data)) => {
                    if stdin.as_mut().is_some_and(|s| s.write_all(&data).and_then(|_| s.flush()).is_err()) {
                        stdin = None;
                    }
                }
                Ok((EOF, _)) => stdin = None,
                _ => break,
            }
        }
        let _ = tx.send((EXIT, vec![]));
    });
    let output = (|| -> Result<()> {
        while open > 0 {
            match rx.recv()? {
                (EOF, _) => open -= 1,
                (EXIT, _) => return Err("connection lost".into()),
                (kind, data) => wr.write(kind, &data)?,
            }
        }
        Ok(())
    })();
    if output.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    output?;
    use std::os::unix::process::ExitStatusExt;
    let code = status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
    wr.write(EXIT, &code.to_be_bytes())?;
    wr.io.shutdown(Shutdown::Write).ok();
    // Let the client hang up first: closing with its input still arriving would reset the
    // connection, and the client could lose the exit code.
    let _ = rx.recv_timeout(Duration::from_secs(5));
    Ok(())
}

pub struct Target {
    pub addresses: Vec<String>,
    /// The (private) keys it may hold, derived from our client keys (see client::host_keys).
    pub keys: Vec<String>,
}

/// A TCP connection to the first of `addr`'s addresses that answers within `timeout`.
pub fn connect(addr: impl ToSocketAddrs, timeout: Duration) -> Result<TcpStream> {
    let mut last = None;
    let tcp = addr.to_socket_addrs()?.find_map(|a| TcpStream::connect_timeout(&a, timeout).map_err(|e| last = Some(e)).ok());
    Ok(tcp.ok_or_else(|| last.map_or("no address".to_string(), |e| e.to_string()))?)
}

fn handshake(address: &str, key: &str, host_key: &str) -> Result<(TcpStream, Cipher, Cipher)> {
    let host = Me::new(host_key.to_string())?;
    let rs = &host.public[..];
    let mut tcp = connect(address, Duration::from_secs(4))?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    let e = PrivateKey::generate(&X25519)?;
    let e_pub = e.compute_public_key()?;
    let kem = DecapsulationKey::generate(&ML_KEM_768)?;
    let mut n = Noise::new(rs);
    n.mix_e(e_pub.as_ref());
    n.mix_dh(&e, rs)?;
    n.mix_key(&host.psk, true);
    let mut hello = [e_pub.as_ref(), &n.encrypt(kem.encapsulation_key()?.key_bytes()?.as_ref())[..]].concat();
    hello.extend_from_slice(ring::hmac::sign(&host.mac1, &hello).as_ref());
    tcp.write_all(&hello)?;
    // A host closes the connection without saying why: another host key or too many connections.
    let mut reply = [0u8; REPLY];
    tcp.read_exact(&mut reply).map_err(|e| format!("{e}: the host dropped us (another host key? too many connections from here?)"))?;
    // Only the holder of the host key can make a reply that opens: this authenticates the host. A
    // changed ciphertext gives another shared secret, so the reply does not open either.
    let (ct, re) = (&reply[..KEM_CT], &reply[KEM_CT..KEM_CT + 32]);
    n.mix_e(re);
    n.mix_dh(&e, re)?;
    n.mix_kem(ct, kem.decapsulate(Ciphertext::from(ct))?.as_ref());
    n.decrypt(&reply[KEM_CT + 32..]).ok_or("the host's reply does not open")?;
    let s = dh_key(key)?;
    let mut finish = n.encrypt(s.compute_public_key()?.as_ref());
    n.mix_dh(&s, re)?;
    let mut sig = [0u8; SIG];
    sig_key(key)?.sign(&signed(&n.h), &mut sig).map_err(|_| "signing failed")?;
    finish.extend(n.encrypt(&sig));
    tcp.write_all(&finish)?;
    tcp.set_read_timeout(None)?;
    let (send, recv) = n.split();
    Ok((tcp, send, recv))
}

/// Client side: runs `req` on the host and returns its exit code. `input` of None forwards our stdin.
pub fn exec(target: &Target, key: &str, req: Request, input: Option<Vec<u8>>) -> Result<i32> {
    let mut last = String::from("no addresses configured");
    let mut session = None;
    // During a client key rotation the host has one of two keys, and the first message must be
    // encrypted to the right one, so each is tried in turn.
    'found: for a in &target.addresses {
        for host_key in &target.keys {
            match handshake(a, key, host_key) {
                Ok(s) => {
                    session = Some(s);
                    break 'found;
                }
                Err(e) => last = format!("{a}: {e}"),
            }
        }
    }
    let (tcp, send, recv) = session.ok_or(last)?;
    let (mut rd, mut wr) = halves(tcp, send, recv)?;
    wr.write(REQ, &serde_json::to_vec(&req)?)?;
    let _raw = req.tty.is_some().then(RawMode::enable);
    // Not waited for: stdin may never reach EOF.
    std::thread::spawn(move || -> Result<()> {
        let mut src: Box<dyn Read + Send> = match input {
            Some(data) => Box::new(std::io::Cursor::new(data)),
            None => Box::new(std::io::stdin()),
        };
        let mut buf = vec![0; 32 << 10];
        while let n @ 1.. = src.read(&mut buf)? {
            wr.write(STDIN, &buf[..n])?;
        }
        wr.write(EOF, &[])
    });
    let mut answered = false;
    loop {
        let frame = rd.read();
        // The host checks our key only after the handshake, and drops us without a word.
        if frame.is_err() && !answered {
            return Err(format!("the host dropped us (does it trust this client key, {}?)", public_key(key).unwrap_or_default()).into());
        }
        answered = true;
        match frame {
            Ok((STDOUT, d)) => std::io::stdout().write_all(&d).and_then(|_| std::io::stdout().flush())?,
            Ok((STDERR, d)) => std::io::stderr().write_all(&d)?,
            Ok((EXIT, d)) if d.len() == 4 => return Ok(i32::from_be_bytes(d.try_into().unwrap())),
            Ok(_) => return Err("unexpected frame".into()),
            Err(e) => return Err(format!("connection lost: {e}").into()),
        }
    }
}

pub fn terminal_size() -> Option<(u16, u16)> {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    (unsafe { libc::ioctl(0, libc::TIOCGWINSZ, &mut ws) } == 0).then_some((ws.ws_row, ws.ws_col))
}

pub struct RawMode(libc::termios);

impl RawMode {
    /// Changes the terminal's settings with `f` until dropped.
    fn with(f: impl FnOnce(&mut libc::termios)) -> Self {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        unsafe { libc::tcgetattr(0, &mut t) };
        let saved = t;
        f(&mut t);
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &t) };
        RawMode(saved)
    }

    pub fn enable() -> Self {
        Self::with(|t| unsafe { libc::cfmakeraw(t) })
    }

    pub fn no_echo() -> Self {
        Self::with(|t| t.c_lflag &= !libc::ECHO)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.0) };
    }
}
