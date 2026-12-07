// secrets.toml: sections of string values, kept in git. The value of every `enc_*` key is stored as
// "ENC[hex(nonce, ciphertext, tag)]": ChaCha20-Poly1305 under a key derived from the client key
// (net::secrets_key), with its path (section.key) as associated data, so values cannot be moved.
// Edits replace only those values in the text (found by the TOML parser, with their positions), so
// comments, layout and the ciphertext of unchanged values stay as they are.
use crate::net::{hex, unhex};
use crate::Result;
use ring::aead::{Aad, LessSafeKey, Nonce};
use std::collections::HashMap;
use std::ops::Range;
use toml::de::{DeTable, DeValue};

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

/// An `enc_*` value of secrets.toml: its path (section.key), the lines it takes (from its key's line
/// to the end of its value's, newline included), where its value is, and the value.
struct Enc {
    path: String,
    lines: Range<usize>,
    span: Range<usize>,
    value: String,
}

/// The start of the line holding `pos`, and the end of the one holding `end` (after its newline).
fn lines(text: &str, pos: usize, end: usize) -> Range<usize> {
    let start = text[..pos].rfind('\n').map_or(0, |i| i + 1);
    start..text[end..].find('\n').map_or(text.len(), |i| end + i + 1)
}

/// The `enc_*` values of `text`, in order. Each must be a string set as `enc_x = ...` at the start
/// of a line in a [section] (not as a dotted key or in an inline table), so that the lines `portion`
/// removes hold that value alone.
fn values(text: &str) -> Result<Vec<Enc>> {
    fn walk(text: &str, path: &str, depth: usize, v: &DeValue, out: &mut Vec<Enc>) -> Result<()> {
        let items: Vec<_> = match v {
            DeValue::Table(t) => t.iter().map(|(k, v)| (Some(k), v)).collect(),
            DeValue::Array(a) => a.iter().map(|v| (None, v)).collect(),
            _ => return Ok(()),
        };
        for (k, v) in items {
            let p = match k {
                Some(k) if path.is_empty() => k.get_ref().to_string(),
                Some(k) => format!("{path}.{}", k.get_ref()),
                None => path.to_string(),
            };
            match (k, v.get_ref()) {
                (Some(k), value) if k.get_ref().starts_with("enc_") => {
                    let DeValue::String(s) = value else { return Err(format!("{p}: an enc_ value must be a string").into()) };
                    let lines = lines(text, k.span().start, v.span().end);
                    if depth != 1 || !text[lines.start..k.span().start].trim().is_empty() {
                        return Err(format!("{p}: set an enc_ value as enc_name = \"...\" on its own line, directly in a [section]").into());
                    }
                    out.push(Enc { path: p, lines, span: v.span(), value: s.to_string() });
                }
                _ => walk(text, &p, depth + 1, v.get_ref(), out)?,
            }
        }
        Ok(())
    }
    let doc = DeTable::parse(text).map_err(|e| format!("secrets.toml: {e}"))?;
    let mut out = vec![];
    walk(text, "", 0, &DeValue::Table(doc.into_inner()), &mut out)?;
    out.sort_by_key(|e| e.span.start);
    Ok(out)
}

/// Replaces the value of every `enc_*` key of `text` with `f(path, value)`.
fn map(text: &str, mut f: impl FnMut(&str, String) -> Result<String>) -> Result<String> {
    let (mut out, mut at) = (String::new(), 0);
    for e in values(text)? {
        out += &text[at..e.span.start];
        out += &quote(&f(&e.path, e.value)?);
        at = e.span.end;
    }
    Ok(out + &text[at..])
}

/// Refuses a secrets.toml with an `enc_` value that is not encrypted or not set as `values` needs.
pub fn check(text: &str) -> Result<()> {
    match values(text)?.into_iter().find(|e| !e.value.starts_with("ENC[")) {
        Some(e) => Err(format!("{} is not encrypted: run `infra secrets encrypt`", e.path).into()),
        None => Ok(()),
    }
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
    let kept: HashMap<String, (String, String)> = values(old)?.into_iter()
        .filter_map(|e| Some((e.path.clone(), (open(&key, &e.path, &e.value)?.ok()?, e.value))))
        .collect();
    let sealed = map(plain, |path, v| match kept.get(path) {
        _ if v.starts_with("ENC[") => Ok(v),
        Some((p, sealed)) if *p == v => Ok(sealed.clone()),
        _ => seal(&key, path, &v),
    })?;
    check(&sealed)?;
    Ok(sealed)
}

/// Sets `path` (section.enc_name) to `value`, encrypted: its value is replaced, or a line is added
/// after its section's last value (or header), or at the end of the file in a new section.
pub fn set(text: &str, path: &str, value: &str, key: &str) -> Result<String> {
    let (section, name) = path.split_once('.').filter(|(_, n)| n.starts_with("enc_") && !n.contains('.')).ok_or("expected section.enc_name")?;
    let sealed = quote(&seal(&cipher(key)?, path, value)?);
    let out = if let Some(e) = values(text)?.into_iter().find(|e| e.path == path) {
        format!("{}{sealed}{}", &text[..e.span.start], &text[e.span.end..])
    } else {
        let doc = DeTable::parse(text).map_err(|e| format!("secrets.toml: {e}"))?;
        // A [section]'s value spans its header; its subsections' headers (also tables) come later.
        let found = doc.get_ref().iter().find(|(k, _)| k.get_ref() == section).map(|(_, v)| match v.get_ref() {
            DeValue::Table(t) => t.values().filter(|v| !(matches!(v.get_ref(), DeValue::Table(_)) && text[v.span()].starts_with('[')))
                .map(|v| v.span().end).max().unwrap_or(v.span().end),
            _ => v.span().end,
        });
        match found {
            Some(end) => {
                let at = lines(text, end, end).end;
                let nl = if text[..at].ends_with('\n') { "" } else { "\n" };
                format!("{}{nl}{name} = {sealed}\n{}", &text[..at], &text[at..])
            }
            None => format!("{}\n\n[{section}]\n{name} = {sealed}\n", text.trim_end()),
        }
    };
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
pub fn portion(text: &str, host: &str) -> Result<String> {
    let (mut out, mut at) = (String::new(), 0);
    for e in values(text)? {
        let section = e.path.split_once('.').map_or("", |(s, _)| s);
        if section != "shared" && section != host {
            out += &text[at..e.lines.start];
            at = e.lines.end;
        }
    }
    Ok(out + &text[at..])
}
