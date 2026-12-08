// Alerts (see host::watch): an ntfy POST, and email over SMTP with TLS from the start
// (smtps://host[:port], 465 by default) when that fails or is not set.
use crate::spec::{Email, Notify};
use crate::{http, Result};
use std::io::{BufRead, BufReader, Write};

pub fn ntfy(url: &str, title: &str, message: &str) -> Result<()> {
    match http::request("POST", url, &[("Title", title)], message)?.0 {
        200 => Ok(()),
        s => Err(format!("{url}: HTTP {s}").into()),
    }
}

fn base64(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    data.chunks(3).flat_map(|c| {
        let n = c.iter().enumerate().fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
        (0..4).map(move |i| if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' })
    }).collect()
}

/// Sends an email to `to`, logging in with AUTH PLAIN.
pub fn email(e: &Email, title: &str, message: &str) -> Result<()> {
    let server = e.smtp.strip_prefix("smtps://").ok_or("smtp: expected smtps://host[:port]")?;
    let (host, port) = http::host_port(server, 465)?;
    let mut s = BufReader::new(http::connect(host, port)?);
    let (from, to) = (&e.from, &e.to);
    let auth = base64(format!("\0{}\0{}", e.user, e.password).as_bytes());
    // `from` may carry a name ("Name <address>"); MAIL FROM takes just the address.
    let address = from.rsplit_once('<').map_or(from.as_str(), |(_, a)| a.trim_end_matches('>'));
    // SMTP lines end in CRLF (servers may refuse a bare LF), and a body line starting with "." gets
    // another, so that only the final "." ends the message.
    let body: Vec<String> = message.lines().map(|l| if l.starts_with('.') { format!(".{l}") } else { l.to_string() }).collect();
    let mail = format!("From: {from}\r\nTo: {to}\r\nSubject: {title}\r\n\r\n{}\r\n.", body.join("\r\n"));
    // The server speaks first, then answers each command: "250-..." lines continue a reply,
    // "250 ..." ends it; 2xx and 3xx (DATA's 354) go on.
    for cmd in ["", "EHLO infra", &format!("AUTH PLAIN {auth}"), &format!("MAIL FROM:<{address}>"), &format!("RCPT TO:<{to}>"), "DATA", &mail, "QUIT"] {
        if !cmd.is_empty() {
            write!(s.get_mut(), "{cmd}\r\n")?;
            s.get_mut().flush()?;
        }
        loop {
            let mut line = String::new();
            s.read_line(&mut line)?;
            if !line.starts_with(['2', '3']) {
                return Err(format!("smtp: {}", if line.is_empty() { "connection closed" } else { line.trim() }).into());
            }
            if line.as_bytes().get(3) != Some(&b'-') {
                break;
            }
        }
    }
    Ok(())
}

/// Sends an alert through ntfy, and by email when that fails or is not set; with `every`, through
/// each way that is set (`infra <host> notify`). Returns each way's result.
pub fn send(n: &Notify, title: &str, message: &str, every: bool) -> Vec<(&'static str, Result<()>)> {
    let message = if message.is_empty() { title } else { message };
    let mut sent = vec![];
    if let Some(url) = &n.ntfy {
        sent.push(("ntfy", ntfy(url, title, message)));
    }
    if let Some(e) = n.email.as_ref().filter(|_| every || !sent.iter().any(|s| s.1.is_ok())) {
        sent.push(("email", email(e, title, message)));
    }
    sent
}
