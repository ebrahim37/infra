// HTTP requests for registries (update.rs) and alerts (notify.rs) through reqwest, which iroh
// already brings (no redirects or proxies), and the TLS connections SMTP uses. Servers are checked
// against the system CA bundle (ca-certificates).
use crate::Result;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// A TLS connection to `host`, for SMTP.
pub fn connect(host: &str, port: u16) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    // The first of the host's addresses that answers.
    let mut last = None;
    let tcp = (host, port).to_socket_addrs()?.find_map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(15)).map_err(|e| last = Some(e)).ok());
    let tcp = tcp.ok_or_else(|| last.map_or("no address".to_string(), |e| e.to_string()))?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    let conn = rustls::ClientConnection::new(config()?, host.to_string().try_into()?)?;
    Ok(rustls::StreamOwned::new(conn, tcp))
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

/// The host and port of `host[:port]` (an IPv6 address in brackets), `default` without a port.
pub fn host_port(authority: &str, default: u16) -> Result<(&str, u16)> {
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.contains(']') => (h, p.parse().map_err(|_| format!("{authority}: bad port"))?),
        _ => (authority, default),
    };
    Ok((host.trim_start_matches('[').trim_end_matches(']'), port))
}

/// reqwest's error with its causes ("error sending request" alone says little).
fn error(e: reqwest::Error) -> crate::Error {
    let mut msg = e.to_string();
    let mut cause = std::error::Error::source(&e);
    while let Some(c) = cause {
        msg += &format!(": {c}");
        cause = c.source();
    }
    msg.into()
}

pub fn request(method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> Result<Response> {
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured((*config()?).clone())
        .user_agent("infra")
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(30))
        .build()
        .map_err(error)?;
    let mut req = client.request(reqwest::Method::from_bytes(method.as_bytes())?, url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    if !body.is_empty() {
        req = req.body(body.to_string());
    }
    crate::net::block_on(async {
        let mut r = req.send().await.map_err(error)?;
        let headers = r.headers().iter().map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
        let mut data = vec![];
        while let Some(chunk) = r.chunk().await.map_err(error)? {
            if data.len() + chunk.len() > MAX_RESPONSE {
                return Err(format!("{url}: response larger than {MAX_RESPONSE} bytes").into());
            }
            data.extend_from_slice(&chunk);
        }
        Ok((r.status().as_u16(), headers, String::from_utf8_lossy(&data).into_owned()))
    })
}
