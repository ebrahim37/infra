// secrets.toml: sections of string values, kept in git. The value of every `enc_*` key is stored as
// "ENC[hex(nonce, ciphertext, tag)]": ChaCha20-Poly1305 under a key derived from the client key
// (net::secrets_key), with its path (section.key) as associated data, so values cannot be moved.
use crate::net::{hex, unhex};
use crate::Result;
use ring::aead::{Aad, LessSafeKey, Nonce};
use std::collections::HashMap;

fn cipher(key: &str) -> Result<LessSafeKey> {
    let key = unhex(key)?;
    if key.len() != 32 {
        return Err("invalid secrets key".into());
    }
    Ok(crate::net::cipher(&key))
}

fn seal(key: &LessSafeKey, path: &str, plain: &str) -> Result<String> {
    let nonce = crate::net::random::<12>();
    let mut data = plain.as_bytes().to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(path), &mut data).map_err(|_| "encryption failed")?;
    Ok(format!("ENC[{}{}]", hex(&nonce), hex(&data)))
}

/// The plaintext of an "ENC[...]" value; None for any other value.
fn open(key: &LessSafeKey, path: &str, value: &str) -> Option<Result<String>> {
    let sealed = unhex(value.strip_prefix("ENC[")?.strip_suffix(']')?);
    Some((|| {
        let mut data = sealed?;
        if data.len() < 12 {
            return Err("invalid value".into());
        }
        let nonce = Nonce::try_assume_unique_for_key(&data[..12]).unwrap();
        let plain = key.open_in_place(nonce, Aad::from(path), &mut data[12..]).map_err(|_| format!("{path}: cannot decrypt (another client key?)"))?;
        Ok(String::from_utf8(plain.to_vec())?)
    })())
}

/// The lines of `text`, each with the `[section]` it is in.
fn sections(text: &str) -> impl Iterator<Item = (String, &str)> {
    let mut section = String::new();
    text.lines().map(move |line| {
        if let Some(s) = line.trim().strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.trim().to_string();
        }
        (section.clone(), line)
    })
}

/// Rewrites the value of every `enc_*` line of `text` with `f(path, value)`. Values must be
/// one-line strings (newlines as \n).
fn map(text: &str, mut f: impl FnMut(&str, String) -> Result<String>) -> Result<String> {
    let mut out = String::new();
    for (section, line) in sections(text) {
        let t = line.trim();
        if let Some((k, _)) = t.split_once('=').filter(|(k, _)| k.trim().starts_with("enc_")) {
            let path = format!("{section}.{}", k.trim());
            let value = toml::from_str::<toml::Table>(t).ok().and_then(|t| Some(t.values().next()?.as_str()?.to_string()));
            let value = value.ok_or(format!("{path}: expected a one-line string"))?;
            let indent = &line[..line.len() - line.trim_start().len()];
            out += &format!("{indent}{} = {}\n", k.trim(), quote(&f(&path, value)?));
            continue;
        }
        out += line;
        out.push('\n');
    }
    Ok(out)
}

/// Refuses a secrets.toml with an `enc_` value that is not encrypted: `map` only sees plain
/// `enc_x = "..."` lines directly in a [section], so one written any other way (quoted or dotted
/// key, inline table, nested section) would stay plain text.
pub fn check(text: &str) -> Result<()> {
    fn walk(path: &str, depth: usize, v: &toml::Value) -> Result<()> {
        let items: Vec<(String, &toml::Value)> = match v {
            toml::Value::Table(t) => t.iter().map(|(k, v)| (k.clone(), v)).collect(),
            toml::Value::Array(a) => a.iter().map(|v| (String::new(), v)).collect(),
            _ => return Ok(()),
        };
        for (k, v) in items {
            let p = if k.is_empty() { path.to_string() } else if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
            if k.starts_with("enc_") && depth == 1 && v.as_str().is_some_and(|s| !s.starts_with("ENC[")) {
                return Err(format!("{p} is not encrypted: run `infra secrets encrypt`").into());
            }
            if k.starts_with("enc_") && !(depth == 1 && v.is_str()) {
                return Err(format!("{p}: an enc_ value must be a one-line string, set as enc_name = \"...\" directly in a [section]").into());
            }
            walk(&p, depth + 1, v)?;
        }
        Ok(())
    }
    walk("", 0, &toml::Value::Table(text.parse()?))
}

fn quote(s: &str) -> String {
    let mut q = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => q += "\\\"",
            '\\' => q += "\\\\",
            '\n' => q += "\\n",
            c if c.is_control() => q += &format!("\\u{:04X}", c as u32),
            c => q.push(c),
        }
    }
    q + "\""
}

pub fn decrypt(text: &str, key: &str) -> Result<String> {
    let key = cipher(key)?;
    map(text, |path, v| open(&key, path, &v).unwrap_or(Ok(v)))
}

/// Encrypts the plaintext values of `plain` (secrets.toml after an edit). Values that did not
/// change keep their ciphertext from `old`, so diffs show only what changed.
pub fn encrypt(plain: &str, old: &str, key: &str) -> Result<String> {
    let key = cipher(key)?;
    let mut kept = HashMap::new();
    map(old, |path, v| {
        if let Some(Ok(p)) = open(&key, path, &v) {
            kept.insert(path.to_string(), (p, v.clone()));
        }
        Ok(v)
    })?;
    let sealed = map(plain, |path, v| match kept.get(path) {
        _ if v.starts_with("ENC[") => Ok(v),
        Some((p, sealed)) if *p == v => Ok(sealed.clone()),
        _ => seal(&key, path, &v),
    })?;
    check(&sealed)?;
    Ok(sealed)
}

/// Sets `path` (section.enc_name) to `value`, encrypted: its line is replaced, or one is added at
/// the end of its section (or of the file, in a new section).
pub fn set(text: &str, path: &str, value: &str, key: &str) -> Result<String> {
    let (section, name) = path.split_once('.').filter(|(_, n)| n.starts_with("enc_") && !n.contains('.')).ok_or("expected section.enc_name")?;
    let line = format!("{name} = {}", quote(&seal(&cipher(key)?, path, value)?));
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    // The section's lines (its header first), without blank ones.
    let own: Vec<usize> = sections(text).enumerate().filter(|(_, (s, l))| s == section && !l.trim().is_empty()).map(|(i, _)| i).collect();
    match own.iter().find(|i| lines[**i].split_once('=').is_some_and(|(k, _)| k.trim() == name)) {
        Some(&i) => lines[i] = line,
        None => match own.last() {
            Some(&i) => lines.insert(i + 1, line),
            None => lines.extend([String::new(), format!("[{section}]"), line]),
        },
    }
    let out = lines.join("\n") + "\n";
    check(&out)?;
    Ok(out)
}

/// Re-encrypts values from the `old` key to `new`; values already under `new` stay as they are.
pub fn rekey(text: &str, old: &str, new: &str) -> Result<String> {
    let (old, new) = (cipher(old)?, cipher(new)?);
    map(text, |path, v| match open(&new, path, &v) {
        Some(Ok(_)) | None => Ok(v),
        Some(Err(_)) => seal(&new, path, &open(&old, path, &v).unwrap()?),
    })
}

/// What a host gets of secrets.toml: every plain value (declarations may use other hosts' ones),
/// but the encrypted values of `[shared]` and its own section only.
pub fn portion(text: &str, host: &str) -> String {
    sections(text)
        .filter(|(section, line)| !line.trim().starts_with("enc_") || section == "shared" || section == host)
        .map(|(_, line)| format!("{line}\n"))
        .collect()
}
