// A minimal HTTP/1.1 client (one request per connection; no redirects, proxies or compression)
// for registries (update.rs) and alerts (notify.rs), and the TLS connections it and SMTP use.
// Servers are checked against the system CA bundle (ca-certificates).
use crate::Result;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

pub trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

pub fn connect(host: &str, port: u16, tls: bool) -> Result<Box<dyn Stream>> {
    // The first of the host's addresses that answers.
    let mut last = None;
    let tcp = (host, port).to_socket_addrs()?.find_map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(15)).map_err(|e| last = Some(e)).ok());
    let tcp = tcp.ok_or_else(|| last.map_or("no address".to_string(), |e| e.to_string()))?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    if !tls {
        return Ok(Box::new(tcp));
    }
    let conn = rustls::ClientConnection::new(config()?, host.to_string().try_into()?)?;
    Ok(Box::new(rustls::StreamOwned::new(conn, tcp)))
}

/// The TLS settings, made once per process (the CA bundle is read once).
fn config() -> Result<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(c) = CONFIG.get() {
        return Ok(c.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::pem::PemObject::pem_file_iter("/etc/ssl/certs/ca-certificates.crt")? {
        roots.add(cert?)?;
    }
    let config = rustls::ClientConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(CONFIG.get_or_init(|| config.into()).clone())
}

/// Status, headers (lowercase names) and body.
pub type Response = (u16, Vec<(String, String)>, String);

/// The largest response taken (registry manifests and tag lists are far smaller).
const MAX_RESPONSE: usize = 16 << 20;

pub fn header<'a>(r: &'a Response, name: &str) -> Option<&'a str> {
    r.1.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// Percent-encodes a query value.
pub fn encode(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// The host and port of `host[:port]` (an IPv6 address in brackets), `default` without a port.
pub fn host_port(authority: &str, default: u16) -> Result<(&str, u16)> {
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.contains(']') => (h, p.parse().map_err(|_| format!("{authority}: bad port"))?),
        _ => (authority, default),
    };
    Ok((host.trim_start_matches('[').trim_end_matches(']'), port))
}

fn unchunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![];
    loop {
        let i = b.windows(2).position(|w| w == b"\r\n")?;
        let n = usize::from_str_radix(std::str::from_utf8(&b[..i]).ok()?.split(';').next()?.trim(), 16).ok()?;
        if n == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(i + 2..i + 2 + n)?);
        b = b.get(i + 4 + n..)?;
    }
}

pub fn request(method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> Result<Response> {
    let (tls, rest) = match url.split_once("://") {
        Some(("http", r)) => (false, r),
        Some(("https", r)) => (true, r),
        _ => return Err(format!("{url}: expected an http(s) URL").into()),
    };
    let (authority, path) = rest.find(['/', '?']).map_or((rest, ""), |i| rest.split_at(i));
    let (host, port) = host_port(authority, if tls { 443 } else { 80 })?;
    let mut s = connect(host, port, tls)?;
    let mut req = format!("{method} /{} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: infra\r\nConnection: close\r\nContent-Length: {}\r\n", path.trim_start_matches('/'), body.len());
    for (k, v) in headers {
        req += &format!("{k}: {v}\r\n");
    }
    s.write_all(format!("{req}\r\n{body}").as_bytes())?;
    s.flush()?;
    let mut data = vec![];
    // Servers that close without a TLS close_notify end in UnexpectedEof. Anyone on the path can
    // cut a connection like that, so then only the response's own length shows it is complete.
    let closed = match Read::by_ref(&mut s).take(MAX_RESPONSE as u64 + 1).read_to_end(&mut data) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => false,
        Err(e) => return Err(e.into()),
    };
    if data.len() > MAX_RESPONSE {
        return Err(format!("{url}: response larger than {MAX_RESPONSE} bytes").into());
    }
    let end = data.windows(4).position(|w| w == b"\r\n\r\n").ok_or(format!("{url}: bad response"))?;
    let head = String::from_utf8_lossy(&data[..end]).into_owned();
    let mut lines = head.lines();
    let status = lines.next().and_then(|l| l.split_whitespace().nth(1)?.parse().ok()).ok_or(format!("{url}: no HTTP status"))?;
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    let mut body = data[end + 4..].to_vec();
    let length = headers.iter().find(|(k, _)| k == "content-length").map(|(_, v)| v.parse::<usize>()).transpose().map_err(|_| format!("{url}: bad Content-Length"))?;
    if method == "HEAD" || matches!(status, 100..=199 | 204 | 304) {
        body.clear();
    } else if headers.iter().any(|(k, v)| k == "transfer-encoding" && v.contains("chunked")) {
        body = unchunk(&body).ok_or(format!("{url}: bad or cut chunked body"))?;
    } else if let Some(n) = length {
        if body.len() < n {
            return Err(format!("{url}: response cut short").into());
        }
        body.truncate(n);
    } else if !closed {
        return Err(format!("{url}: connection cut without a TLS close_notify").into());
    }
    Ok((status, headers, String::from_utf8_lossy(&body).into_owned()))
}
