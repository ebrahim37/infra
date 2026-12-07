// Management channel: iroh (QUIC with TLS 1.3, NAT hole punching and relays) between keys both sides
// know in advance: the client's is in the host's root, the host's is derived from the client's. Each
// side's iroh key (Ed25519, its endpoint id) is derived from its key file, so a client dials a host
// by name: its address hints (host.toml) and the shared relay list (see relay_mode) only help find
// it. No address lookup service is used, so nothing is published.
//
// iroh's own authentication is Ed25519, which a quantum computer could forge, so each connection
// must also have used ML-KEM (X25519MLKEM768, see binding) and both sides prove their keys again,
// over the connection's TLS exporter: the host with an HMAC under a pre-shared key derived from its
// key (see psk), the client with an ML-DSA-44 signature. A man in the middle has two connections
// with two exporters, so neither proof passes it; the client sends nothing else before the host's.
// After that, every request is "run this argv", in frames of [kind: u8][len: u16 BE][payload] on
// one QUIC stream. Host-side operations are `infra local ...` argvs.
use crate::Result;
use iroh::endpoint::{presets, BindOpts, Connection, Incoming, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, RelayMode, RelayUrl, SecretKey, TransportAddr};
use ring::aead::{LessSafeKey, UnboundKey, CHACHA20_POLY1305};
use ring::signature::{KeyPair, PqdsaKeyPair, ML_DSA_44, ML_DSA_44_SIGNING};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::ToSocketAddrs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::sync::{mpsc, Arc, OnceLock};
use std::time::Duration;

pub const PORT: u16 = 7350;
const ALPN: &[u8] = b"infra/1";
const REQ: u8 = 0;
const STDIN: u8 = 1;
const STDOUT: u8 = 1;
const STDERR: u8 = 2;
const EXIT: u8 = 3;
const EOF: u8 = 4;
/// A frame's payload (its length is a u16).
const MAX_FRAME: usize = 65535;
/// An ML-DSA-44 signature, and the host's proof (an HMAC-SHA256).
const SIG: usize = 2420;
const PROOF: usize = 32;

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

/// The iroh key of a key file, derived like every other key made from it.
fn iroh_key(private_hex: &str) -> Result<SecretKey> {
    Ok(SecretKey::from_bytes(&derive(private_hex, "infra iroh v1")?))
}

/// A key file's public key: its iroh endpoint id.
pub fn public_key(private_hex: &str) -> Result<String> {
    Ok(iroh_key(private_hex)?.public().to_string())
}

/// The ML-DSA-44 key of a key file, which clients sign the connection with.
fn sig_key(private_hex: &str) -> Result<PqdsaKeyPair> {
    Ok(PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &derive(private_hex, "infra mldsa44 v1")?).map_err(|_| "invalid key")?)
}

/// A client key's line in a host's /etc/infra/clients: its endpoint id and ML-DSA-44 public key.
pub fn client_line(private_hex: &str) -> Result<String> {
    Ok(format!("{} {}", public_key(private_hex)?, hex(sig_key(private_hex)?.public_key().as_ref())))
}

/// The pre-shared key of the host key `private_hex`, which the host proves itself with (HMAC-SHA256).
fn psk(private_hex: &str) -> Result<ring::hmac::Key> {
    Ok(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &derive(private_hex, "infra psk v1")?))
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut c = ring::hmac::Context::with_key(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key));
    parts.iter().for_each(|p| c.update(p));
    c.sign().as_ref().try_into().unwrap()
}

/// ChaCha20-Poly1305 with a 32-byte key (panics on any other length).
pub fn cipher(k: &[u8]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, k).unwrap())
}

/// The relays of a relays file (see client::relays): one URL per line, or `n0` for n0's public
/// relays. A host connects to the closest one; clients try each to reach it.
fn relay_mode(text: &str) -> Result<RelayMode> {
    let mut urls: Vec<RelayUrl> = vec![];
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        match l {
            "n0" => urls.extend(RelayMode::Default.relay_map().urls::<Vec<_>>()),
            _ => urls.push(l.parse().map_err(|e| format!("relay {l}: {e}"))?),
        }
    }
    Ok(if urls.is_empty() { RelayMode::Disabled } else { RelayMode::custom(urls) })
}

/// The runtime iroh runs on. The rest stays synchronous: it waits for iroh with block_on.
fn block_on<F: Future>(f: F) -> F::Output {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap()).block_on(f)
}

/// An endpoint with the iroh key of `private_hex`: a host's on UDP `port`, a client's on any.
async fn endpoint(private_hex: &str, port: Option<u16>, relays: &str) -> Result<Endpoint> {
    let mut b = Endpoint::builder(presets::Minimal).secret_key(iroh_key(private_hex)?).relay_mode(relay_mode(relays)?);
    if let Some(port) = port {
        b = b.alpns(vec![ALPN.to_vec()]).clear_ip_transports().bind_addr(("0.0.0.0", port))?
            .bind_addr_with_opts(("::", port), BindOpts::default().set_is_required(false))?;
    }
    Ok(b.bind().await?)
}

/// What both sides prove they hold their keys for: the connection's TLS exporter. It must have
/// used ML-KEM, as both sides prefer (only n0's relays get X25519 alone), so its keys stay secret
/// against a quantum computer.
fn binding(conn: &Connection) -> Result<[u8; 32]> {
    let data = conn.handshake_data().and_then(|d| d.downcast::<noq::crypto::rustls::HandshakeData>().ok());
    if data.and_then(|d| d.negotiated_key_exchange_group) != Some(rustls::NamedGroup::X25519MLKEM768) {
        return Err("the connection did not use ML-KEM".into());
    }
    let mut e = [0u8; 32];
    conn.export_keying_material(&mut e, b"infra v1", &[]).map_err(|_| "no TLS exporter")?;
    Ok(e)
}

/// What the host (its HMAC) or a client (its signature) proves its key for, given exporter `e`.
fn proven(side: &str, e: &[u8; 32]) -> Vec<u8> {
    [format!("infra {side} v1 ").as_bytes(), e].concat()
}

/// The host's side of a connection, within 5 seconds (see daemon): a trusted client's iroh key,
/// ML-KEM, then its signature, answered with the host's proof. Returns the session's stream and the
/// client's endpoint id.
async fn accept(incoming: Incoming, psk: &ring::hmac::Key) -> Result<(Connection, Reader, Writer, String)> {
    let conn = incoming.accept()?.await?;
    let e = binding(&conn)?;
    let peer = conn.remote_id().to_string();
    // The trusted client keys are part of the root (see os/build-root).
    let clients = std::fs::read_to_string("/etc/infra/clients").unwrap_or_default();
    let sig_pub = clients.lines().find_map(|l| l.split_once(' ').filter(|(k, _)| *k == peer).map(|(_, s)| s.trim().to_string()));
    let sig_pub = unhex(&sig_pub.ok_or("untrusted client")?)?;
    let (mut send, mut recv) = conn.accept_bi().await?;
    let mut sig = vec![0u8; SIG];
    recv.read_exact(&mut sig).await?;
    ring::signature::UnparsedPublicKey::new(&ML_DSA_44, sig_pub).verify(&proven("client", &e), &sig).map_err(|_| "bad signature")?;
    send.write_all(ring::hmac::sign(psk, &proven("host", &e)).as_ref()).await?;
    Ok((conn, Reader(recv), Writer(send), peer))
}

/// A session's frames from the peer.
struct Reader(RecvStream);

impl Reader {
    async fn next(&mut self) -> Result<(u8, Vec<u8>)> {
        let mut head = [0u8; 3];
        self.0.read_exact(&mut head).await?;
        let mut data = vec![0; u16::from_be_bytes([head[1], head[2]]) as usize];
        self.0.read_exact(&mut data).await?;
        Ok((head[0], data))
    }

    fn read(&mut self) -> Result<(u8, Vec<u8>)> {
        block_on(self.next())
    }
}

/// A session's frames to the peer.
struct Writer(SendStream);

impl Writer {
    fn write(&mut self, kind: u8, data: &[u8]) -> Result<()> {
        if data.len() > MAX_FRAME {
            return Err("frame too large".into());
        }
        Ok(block_on(self.0.write_all(&[&[kind][..], &(data.len() as u16).to_be_bytes(), data].concat()))?)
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

/// Host side: listens on UDP `port` (all IPv4/IPv6 addresses) and at its closest relay from
/// /etc/infra/relays, and runs authenticated requests, as the key in `key_path`. The trusted client
/// keys are read for each connection. A new key or relay list (from sync, regenerate or rotate)
/// ends the daemon once no session is open, and init starts it again with them.
pub fn daemon(key_path: String, port: u16) -> Result<()> {
    eprintln!("infra: listening on UDP port {port}");
    let current = move || (crate::read_trimmed(&key_path), crate::read_trimmed("/etc/infra/relays").unwrap_or("n0".into()));
    let started = current();
    let key = started.0.clone().ok_or("cannot read the host key")?;
    block_on(async {
        let ep = endpoint(&key, Some(port), &started.1).await?;
        let psk = psk(&key)?;
        // Held by each session: the daemon ends only when this one is left.
        let open = Arc::new(());
        let idle = Arc::downgrade(&open);
        let watched = ep.clone();
        tokio::spawn(async move {
            while current() == started || idle.strong_count() > 1 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            watched.close().await;
        });
        while let Some(incoming) = ep.accept().await {
            let (open, psk) = (open.clone(), psk.clone());
            tokio::spawn(async move {
                let addr = incoming.remote_addr();
                // Strangers are dropped without a word, and without a log line (scanners are many).
                let Ok(Ok((conn, rd, wr, peer))) = tokio::time::timeout(Duration::from_secs(5), accept(incoming, &psk)).await else { return };
                // Sessions run on their own threads (see Reader, Writer).
                let _ = std::thread::Builder::new().spawn(move || {
                    if let Err(e) = serve(&conn, rd, wr, &peer) {
                        eprintln!("infra: {addr:?}: {e}");
                    }
                    drop(open);
                });
            });
        }
        eprintln!("infra: the host key or relays changed; restarting");
        Ok(())
    })
}

fn serve(conn: &Connection, mut rd: Reader, mut wr: Writer, peer: &str) -> Result<()> {
    let (kind, req) = block_on(async { tokio::time::timeout(Duration::from_secs(10), rd.next()).await }).map_err(|_| "no request")??;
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
    let gone = conn.clone();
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
        // After its input, the client sends nothing more: it is gone once the connection is.
        drop(stdin);
        block_on(gone.closed());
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
    // Closed once the client has the exit code (it waits for that).
    wr.0.finish()?;
    block_on(async { tokio::time::timeout(Duration::from_secs(5), wr.0.stopped()).await.ok() });
    conn.close(0u32.into(), b"");
    Ok(())
}

pub struct Target {
    /// Address hints, host:port.
    pub addresses: Vec<String>,
    /// The (private) keys it may hold, derived from our client keys (see client::host_keys).
    pub keys: Vec<String>,
    /// The relays it may be reached at (see relay_mode).
    pub relays: String,
}

/// The client's side of a connection to `host` if it holds `host_key`: ML-KEM, our signature, then
/// the host's proof.
async fn handshake(ep: Endpoint, key: String, host: EndpointAddr, host_key: String) -> Result<(Connection, Reader, Writer)> {
    let conn = ep.connect(host, ALPN).await?;
    let e = binding(&conn)?;
    let (mut send, mut recv) = conn.open_bi().await?;
    let mut sig = [0u8; SIG];
    sig_key(&key)?.sign(&proven("client", &e), &mut sig).map_err(|_| "signing failed")?;
    send.write_all(&sig).await?;
    // A host drops an untrusted client without a word.
    let mut got = [0u8; PROOF];
    recv.read_exact(&mut got).await.map_err(|e| format!("the host dropped us (does it trust this client key, {}?): {e}", public_key(&key).unwrap_or_default()))?;
    ring::hmac::verify(&psk(&host_key)?, &proven("host", &e), &got).map_err(|_| "the host's proof is wrong")?;
    Ok((conn, Reader(recv), Writer(send)))
}

/// Connects to the host by each of the keys it may hold (all at once), at its address hints and
/// relays, within 15 seconds.
async fn connect(target: &Target, key: &str) -> Result<(Endpoint, Connection, Reader, Writer)> {
    let ep = endpoint(key, None, &target.relays).await?;
    let mut addrs: Vec<TransportAddr> = target.addresses.iter().flat_map(|a| a.to_socket_addrs().into_iter().flatten()).map(TransportAddr::Ip).collect();
    addrs.extend(relay_mode(&target.relays)?.relay_map().urls::<Vec<_>>().into_iter().map(TransportAddr::Relay));
    let mut tries = tokio::task::JoinSet::new();
    for host_key in &target.keys {
        let addr = EndpointAddr::from_parts(iroh_key(host_key)?.public(), addrs.clone());
        tries.spawn(handshake(ep.clone(), key.to_string(), addr, host_key.clone()));
    }
    let mut last = crate::Error::from("no host keys");
    let found = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(t) = tries.join_next().await {
            match t? {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(last)
    }).await;
    let (conn, rd, wr) = found.map_err(|_| "the host did not answer within 15s")??;
    Ok((ep, conn, rd, wr))
}

/// Client side: runs `req` on the host and returns its exit code. `input` of None forwards our stdin.
pub fn exec(target: &Target, key: &str, req: Request, input: Option<Vec<u8>>) -> Result<i32> {
    let (_ep, conn, mut rd, mut wr) = block_on(connect(target, key))?;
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
    let code = loop {
        match rd.read() {
            Ok((STDOUT, d)) => std::io::stdout().write_all(&d).and_then(|_| std::io::stdout().flush())?,
            Ok((STDERR, d)) => std::io::stderr().write_all(&d)?,
            Ok((EXIT, d)) if d.len() == 4 => break i32::from_be_bytes(d.try_into().unwrap()),
            Ok(_) => return Err("unexpected frame".into()),
            Err(e) => return Err(format!("connection lost: {e}").into()),
        }
    };
    // The host closes the connection once it knows we have the exit code.
    block_on(async { tokio::time::timeout(Duration::from_secs(1), conn.closed()).await.ok() });
    Ok(code)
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
