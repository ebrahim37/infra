// `infra update`: images are pinned as name:tag@sha256:digest in declarations, as `image = "..."`
// and as the `from = { ARG = "..." }` base images of a build (passed to its Containerfile as build
// arguments), each moves to the newest tag of the same shape (5.3 -> 5.4, v1.2.3 -> v1.2.4,
// 1.2-alpine -> 1.3-alpine, never 5.3 -> 5.4.1, and a tag without a version such as `latest` keeps
// its name) and is pinned to that tag's digest
// a breaking change (a new major version, as semver) is only reported, unless --breaking is given
// `check-updates = "digest"` keeps the tag (only its digest moves) and reports newer ones
// `check-updates = false` leaves the declaration alone
use crate::client::{walk, Repo};
use crate::http::{header, request, Response};
use crate::{resolve, ui, Result};
use std::path::PathBuf;

struct Pin {
    label: String,
    file: PathBuf,
    image: String,
    digest_only: bool,
}

fn pins(repo: &Repo) -> Result<Vec<Pin>> {
    let mut files = vec![];
    for d in std::fs::read_dir(&repo.root)?.flatten() {
        let p = d.path();
        if p.is_dir() && !["src", "out", ".git"].iter().any(|s| d.file_name() == *s) {
            walk(&p, &mut |f| files.push(f.to_path_buf()))?;
        }
    }
    // by real path, shared declarations are reached through each host's symlink too
    let files: std::collections::BTreeSet<PathBuf> = files.iter().filter(|f| f.extension().is_some_and(|e| e == "toml")).filter_map(|f| f.canonicalize().ok()).collect();
    let mut found = vec![];
    for f in files {
        let t = crate::client::read_toml(&f)?;
        // with the check-updates its includes may set
        let digest_only = match crate::client::with_includes(&f)?.get("check-updates") {
            Some(toml::Value::Boolean(false)) => continue,
            Some(v) => v.as_str() == Some("digest"),
            None => false,
        };
        let from = t.get("from").and_then(|f| f.as_table()).into_iter().flat_map(|t| t.values());
        for image in t.get("image").into_iter().chain(from).filter_map(|v| v.as_str()) {
            if !image.starts_with("localhost/") {
                let label = crate::client::declaration_name(&f).unwrap_or_else(|| f.file_stem().unwrap().to_string_lossy().into_owned());
                found.push(Pin { label, file: f.clone(), image: image.into(), digest_only });
            }
        }
    }
    Ok(found)
}

struct Registry {
    api: String,
    repo: String,
    token: Option<String>,
}

impl Registry {
    /// [registry/]repository
    fn new(name: &str) -> Registry {
        let (registry, repo) = match name.split_once('/') {
            Some((r, rest)) if r.contains(['.', ':']) => (r, rest.to_string()),
            _ => ("docker.io", name.to_string()),
        };
        let repo = if registry == "docker.io" && !repo.contains('/') { format!("library/{repo}") } else { repo };
        let api = if registry == "docker.io" { "registry-1.docker.io" } else { registry };
        Registry { api: api.into(), repo, token: None }
    }

    /// fetches a token when the registry asks for one
    fn get(&mut self, path: &str, head: bool, accept: &str) -> Result<Response> {
        let url = format!("https://{}/v2/{}/{path}", self.api, self.repo);
        loop {
            let auth = self.token.as_ref().map(|t| format!("Bearer {t}")).unwrap_or_default();
            let mut headers = vec![("Accept", accept)];
            if !auth.is_empty() {
                headers.push(("Authorization", &auth));
            }
            let r = request(if head { "HEAD" } else { "GET" }, &url, &headers, "")?;
            match r.0 {
                401 if self.token.is_none() => self.token = Some(self.login(header(&r, "www-authenticate").unwrap_or_default())?),
                200 => return Ok(r),
                s => return Err(format!("{url}: HTTP {s}").into()),
            }
        }
    }

    /// anonymous, from a `Bearer realm=...,service=...,scope=...` challenge
    fn login(&self, challenge: &str) -> Result<String> {
        let params: Vec<(&str, &str)> = challenge.strip_prefix("Bearer ").ok_or(format!("{}: unsupported authentication", self.api))?
            .split(',').filter_map(|p| p.split_once('=')).map(|(k, v)| (k.trim(), v.trim_matches('"'))).collect();
        // only over TLS, the token goes with every request after
        let realm = params.iter().find(|(k, v)| *k == "realm" && v.starts_with("https://")).ok_or("no https realm")?.1;
        let url = reqwest::Url::parse_with_params(realm, params.iter().filter(|(k, _)| *k != "realm"))?;
        let body: serde_json::Value = serde_json::from_str(&request("GET", url.as_str(), &[], "")?.2)?;
        Ok(body.get("token").or(body.get("access_token")).and_then(|t| t.as_str()).ok_or("no token")?.to_string())
    }

    fn tags(&mut self) -> Result<Vec<String>> {
        let mut tags = vec![];
        let mut path = "tags/list?n=1000".to_string();
        loop {
            let r = self.get(&path, false, "application/json")?;
            let body: serde_json::Value = serde_json::from_str(&r.2)?;
            tags.extend(body["tags"].as_array().into_iter().flatten().filter_map(|t| t.as_str().map(String::from)));
            // Link: </v2/<repo>/tags/list?last=...&n=...>; rel="next"
            let next = header(&r, "link").and_then(|l| l.split_once("/tags/")).and_then(|(_, rest)| rest.split_once('>')).map(|(p, _)| format!("tags/{p}"));
            match next {
                Some(p) if p != path => path = p,
                _ => return Ok(tags),
            }
        }
    }

    fn digest(&mut self, tag: &str) -> Result<String> {
        let accept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
        let r = self.get(&format!("manifests/{tag}"), true, accept)?;
        let digest = header(&r, "docker-content-digest").ok_or("the registry sent no digest")?;
        // it goes into a declaration as is, so nothing but a sha256 digest
        match digest.strip_prefix("sha256:") {
            Some(h) if h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) => Ok(digest.to_string()),
            _ => Err(format!("the registry sent a bad digest: {digest:?}").into()),
        }
    }
}

/// with the text around them, which a newer tag must share
fn version(tag: &str) -> Option<(&str, Vec<u64>, &str)> {
    let start = tag.find(|c: char| c.is_ascii_digit())?;
    let len = tag[start..].find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(tag.len() - start);
    let nums = tag[start..start + len].split('.').map(|n| n.parse().ok()).collect::<Option<Vec<u64>>>()?;
    Some((&tag[..start], nums, &tag[start + len..]))
}

fn name_tag(image: &str) -> (&str, &str) {
    let name_tag = image.split('@').next().unwrap();
    name_tag.rsplit_once(':').filter(|(_, t)| !t.contains('/')).unwrap_or((name_tag, "latest"))
}

/// name, tag, the newest tag of that shape without a breaking change, the newest of all, and registry
fn newest(image: &str) -> Result<(String, String, String, String, Registry)> {
    let (name, tag) = name_tag(image);
    let mut reg = Registry::new(name);
    // as semver, the numbers up to the first nonzero one: 2.11 -> 3.0 and 0.2 -> 0.3 may break
    let major = |n: &[u64]| n[..n.iter().position(|&x| x != 0).map_or(n.len(), |i| i + 1)].to_vec();
    let (compatible, newest) = match version(tag) {
        Some((prefix, nums, suffix)) => {
            let found: Vec<_> = reg.tags()?.into_iter()
                .filter_map(|t| {
                    let (p, n, s) = version(&t)?;
                    (p == prefix && s == suffix && n.len() == nums.len() && n >= nums).then_some((n, t))
                })
                .collect();
            let pick = |all: bool| found.iter().filter(|(n, _)| all || major(n) == major(&nums)).max().map_or(tag.to_string(), |(_, t)| t.clone());
            (pick(false), pick(true))
        }
        None => (tag.to_string(), tag.to_string()),
    };
    Ok((name.into(), tag.into(), compatible, newest, reg))
}

pub fn update(repo: &Repo, args: &[String]) -> Result<i32> {
    let check = args.iter().any(|a| a == "--check");
    let breaking = args.iter().any(|a| a == "--breaking");
    let pins = pins(repo)?;
    let mut labels: Vec<&str> = pins.iter().map(|p| p.label.as_str()).collect();
    labels.sort();
    labels.dedup();
    let only: Vec<&str> = args.iter().filter(|a| !a.starts_with('-')).map(|a| resolve("image", a, &labels)).collect();
    let mut code = 0;
    for p in pins.iter().filter(|p| only.is_empty() || only.contains(&p.label.as_str())) {
        // its repository's last part, one declaration may have several images
        let short = name_tag(&p.image).0.rsplit('/').next().unwrap();
        let next = (|| -> Result<(String, String)> {
            let (name, tag, compatible, newest, mut reg) = newest(&p.image)?;
            let target = if p.digest_only { &tag } else if breaking { &newest } else { &compatible };
            let note = if newest != *target { ui::cyan(&format!(" · {newest} is out")) } else { String::new() };
            Ok((format!("{name}:{target}@{}", reg.digest(target)?), note))
        })();
        match next {
            Ok((new, note)) if new == p.image => ui::step(&ui::dim("●"), &p.label, &format!("{}{note}", ui::dim(&format!("{short} {} (unchanged)", name_tag(&new).1)))),
            Ok((new, note)) => {
                let (from, to) = (name_tag(&p.image).1, name_tag(&new).1);
                let what = if !p.image.contains('@') { format!("{} (pinned)", if from == to { to.to_string() } else { format!("{from} -> {to}") }) } else if from == to { format!("{to} (new digest)") } else { format!("{from} -> {to}") };
                ui::step(&ui::yellow("~"), &p.label, &format!("{short} {what}{note}"));
                if !check {
                    std::fs::write(&p.file, std::fs::read_to_string(&p.file)?.replace(&p.image, &new))?;
                }
            }
            Err(e) => {
                ui::step(&ui::red("✖"), &p.label, &ui::red(&e.to_string()));
                code = 1;
            }
        }
    }
    Ok(code)
}
