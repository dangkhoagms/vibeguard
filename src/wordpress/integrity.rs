//! So file lõi WordPress và plugin từ wordpress.org với checksum gốc (md5) của đúng phiên bản.
//! Checksum lấy từ cache `~/.vibeguard/cache/wp/` (hoặc `$VIBEGUARD_HOME/cache/wp/`), thiếu thì tải từ
//! api.wordpress.org / downloads.wordpress.org trừ khi `--offline`. Chỉ gửi phiên bản và tên plugin, không gửi mã nguồn.

use super::{is_core_path, is_php, join};
use crate::detect::{Project, Stack};
use crate::ruledb::Hit;
use crate::walk::SourceFile;
use md5::{Digest, Md5};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct Options<'a> {
    pub offline: bool,
    /// Thư mục cache (mặc định ~/.vibeguard/cache/wp).
    pub cache_dir: PathBuf,
    /// Gốc thư mục quét, để đọc byte gốc khi tính md5 (None: dùng nội dung đã đọc).
    pub root: Option<&'a Path>,
}

pub fn default_cache_dir() -> PathBuf {
    let base = match std::env::var("VIBEGUARD_HOME") {
        Ok(p) => PathBuf::from(p),
        Err(_) => PathBuf::from(std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_else(|_| ".".into())).join(".vibeguard"),
    };
    base.join("cache").join("wp")
}

#[derive(Default)]
pub struct Outcome {
    pub hits: Vec<Hit>,
    /// File đã khớp checksum gốc: không cần chạy luật.
    pub verified: HashSet<String>,
    /// File lõi chưa kiểm được (offline / không tải được): bỏ khỏi luật code, vẫn chạy luật mã độc.
    pub unverified_core: HashSet<String>,
    pub overview: Vec<String>,
}

enum Fetch {
    Found(BTreeMap<String, Vec<String>>),
    NotFound,
    Unavailable(String),
}

fn safe_token(s: &str) -> bool {
    !s.is_empty() && s.len() < 100 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn http_get(url: &str) -> Result<Option<String>, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .http_status_as_error(false)
        .user_agent(crate::web::http::user_agent())
        .build()
        .into();
    let mut resp = agent.get(url).call().map_err(|e| e.to_string())?;
    match resp.status().as_u16() {
        200 => resp.body_mut().with_config().limit(20 * 1024 * 1024).read_to_string().map(Some).map_err(|e| e.to_string()),
        404 => Ok(None),
        s => Err(format!("HTTP {s}")),
    }
}

/// Đọc cache; nếu thiếu và được phép thì tải, chuẩn hoá về {đường dẫn: [md5…]} rồi ghi cache.
fn fetch(opts: &Options, cache_name: &str, url: &str, parse: fn(&str) -> Option<BTreeMap<String, Vec<String>>>) -> Fetch {
    let path = opts.cache_dir.join(cache_name);
    if let Ok(s) = std::fs::read_to_string(&path) {
        if s.trim() == "null" {
            return Fetch::NotFound;
        }
        if let Ok(m) = serde_json::from_str::<BTreeMap<String, Vec<String>>>(&s) {
            return Fetch::Found(m);
        }
    }
    if opts.offline {
        return Fetch::Unavailable("--offline".into());
    }
    match http_get(url) {
        Ok(Some(body)) => match parse(&body) {
            Some(m) => {
                let _ = std::fs::create_dir_all(&opts.cache_dir);
                let _ = std::fs::write(&path, serde_json::to_string(&m).unwrap_or_default());
                Fetch::Found(m)
            }
            None => {
                let _ = std::fs::create_dir_all(&opts.cache_dir);
                let _ = std::fs::write(&path, "null");
                Fetch::NotFound
            }
        },
        Ok(None) => {
            let _ = std::fs::create_dir_all(&opts.cache_dir);
            let _ = std::fs::write(&path, "null");
            Fetch::NotFound
        }
        Err(e) => Fetch::Unavailable(e),
    }
}

fn parse_core(body: &str) -> Option<BTreeMap<String, Vec<String>>> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let obj = v.get("checksums")?.as_object()?;
    // API trả {"checksums": {"<version>": {...}}} khi hỏi nhiều bản, hoặc thẳng {path: md5}.
    let obj = if obj.values().all(|x| x.is_object()) && obj.len() == 1 { obj.values().next()?.as_object()? } else { obj };
    Some(obj.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), vec![s.to_string()]))).collect())
}

fn parse_plugin(body: &str) -> Option<BTreeMap<String, Vec<String>>> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let files = v.get("files")?.as_object()?;
    Some(
        files
            .iter()
            .map(|(k, x)| {
                let md5 = match x.get("md5") {
                    Some(serde_json::Value::String(s)) => vec![s.clone()],
                    Some(serde_json::Value::Array(a)) => a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect(),
                    _ => vec![],
                };
                (k.clone(), md5)
            })
            .collect(),
    )
}

fn md5_of(f: &SourceFile, root: Option<&Path>) -> String {
    let bytes = root.and_then(|r| std::fs::read(r.join(&f.rel)).ok()).unwrap_or_else(|| f.content.as_bytes().to_vec());
    let d = Md5::digest(&bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn core_locale(files: &[SourceFile], p: &Project) -> String {
    let vf = join(&p.root, "wp-includes/version.php");
    files
        .iter()
        .find(|f| f.rel == vf)
        .and_then(|f| {
            let re = regex::Regex::new(r#"\$wp_local_package\s*=\s*'([A-Za-z_]+)'"#).ok()?;
            re.captures(&f.content).map(|c| c[1].to_string())
        })
        .unwrap_or_else(|| "en_US".into())
}

pub fn check(files: &[SourceFile], projects: &[Project], paths: &[String], opts: &Options) -> Outcome {
    let mut out = Outcome::default();
    for p in projects.iter().filter(|p| super::is_site(p, paths)) {
        let mine: Vec<&SourceFile> = files.iter().filter(|f| p.contains(&f.rel) && crate::detect::project_for(projects, &f.rel).is_some_and(|q| q.root == p.root)).collect();
        let core_files: Vec<&&SourceFile> = mine.iter().filter(|f| is_core_path(p.local(&f.rel))).collect();
        let version = p.get(Stack::WordPress).and_then(|d| d.version.clone()).filter(|_| paths.contains(&join(&p.root, "wp-includes/version.php")));

        // ── Lõi ──
        let core = match &version {
            Some(v) if safe_token(v) => {
                let locale = core_locale(files, p);
                let locale = if safe_token(&locale) { locale } else { "en_US".into() };
                let url = format!("https://api.wordpress.org/core/checksums/1.0/?version={v}&locale={locale}");
                (fetch(opts, &format!("core-{v}-{locale}.json"), &url, parse_core), format!("{v} ({locale})"))
            }
            _ => (Fetch::Unavailable("không đọc được phiên bản từ wp-includes/version.php".into()), String::new()),
        };
        match core.0 {
            Fetch::Found(sums) => {
                let (mut ok, mut modified, mut unknown) = (0, 0, 0);
                for f in &core_files {
                    let local = p.local(&f.rel);
                    match sums.get(local) {
                        Some(expect) => {
                            if expect.iter().any(|e| e.eq_ignore_ascii_case(&md5_of(f, opts.root))) {
                                ok += 1;
                                out.verified.insert(f.rel.clone());
                            } else {
                                modified += 1;
                                out.hits.push(Hit::new("WP-CORE-MODIFIED", &f.rel, None, local.to_string()).note(format!("khác bản gốc WordPress {}", core.1)));
                            }
                        }
                        None if is_php(&f.ext()) && (local.starts_with("wp-admin/") || local.starts_with("wp-includes/")) => {
                            unknown += 1;
                            out.hits.push(Hit::new("WP-CORE-UNKNOWN-FILE", &f.rel, None, local.to_string()).note(format!("không có trong WordPress {}", core.1)));
                        }
                        None => {
                            out.unverified_core.insert(f.rel.clone());
                        }
                    }
                }
                out.overview.push(format!("Lõi {}: {ok} file lõi khớp checksum, {modified} file bị sửa, {unknown} file lạ", core.1));
            }
            Fetch::NotFound => {
                out.unverified_core.extend(core_files.iter().map(|f| f.rel.clone()));
                out.overview.push(format!("Lõi {}: wordpress.org không có checksum cho bản này, chưa kiểm được file lõi", core.1));
            }
            Fetch::Unavailable(why) => {
                out.unverified_core.extend(core_files.iter().map(|f| f.rel.clone()));
                out.overview.push(format!("Lõi {}: chưa so checksum file lõi ({why})", core.1).replace("Lõi :", "Lõi:"));
            }
        }

        // ── Plugin từ wordpress.org ──
        let plugin_prefix = "wp-content/plugins/";
        let mut slugs: BTreeMap<String, Option<String>> = BTreeMap::new();
        re_header(&mine, p, plugin_prefix, &mut slugs);
        let (mut ok_p, mut mod_p, mut custom, mut unchecked) = (0, 0, Vec::new(), 0);
        for (slug, ver) in &slugs {
            let Some(ver) = ver.as_ref().filter(|v| safe_token(v) && safe_token(slug)) else {
                custom.push(slug.clone());
                continue;
            };
            let url = format!("https://downloads.wordpress.org/plugin-checksums/{slug}/{ver}.json");
            match fetch(opts, &format!("plugin-{slug}-{ver}.json"), &url, parse_plugin) {
                Fetch::Found(sums) => {
                    let dir = format!("{plugin_prefix}{slug}/");
                    let mut bad = 0;
                    for f in mine.iter().filter(|f| p.local(&f.rel).starts_with(&dir)) {
                        let inner = &p.local(&f.rel)[dir.len()..];
                        match sums.get(inner) {
                            Some(expect) if expect.iter().any(|e| e.eq_ignore_ascii_case(&md5_of(f, opts.root))) => {
                                out.verified.insert(f.rel.clone());
                            }
                            Some(_) => {
                                bad += 1;
                                out.hits.push(Hit::new("WP-PLUGIN-MODIFIED", &f.rel, None, p.local(&f.rel).to_string()).note(format!("khác bản gốc {slug} {ver} trên wordpress.org")));
                            }
                            None if is_php(&f.ext()) => {
                                bad += 1;
                                out.hits.push(
                                    Hit::new("WP-PLUGIN-MODIFIED", &f.rel, None, p.local(&f.rel).to_string())
                                        .severity(crate::finding::Severity::Critical)
                                        .note(format!("file PHP lạ, không có trong {slug} {ver} trên wordpress.org")),
                                );
                            }
                            None => {}
                        }
                    }
                    if bad > 0 { mod_p += 1 } else { ok_p += 1 }
                }
                Fetch::NotFound => custom.push(slug.clone()),
                Fetch::Unavailable(_) => unchecked += 1,
            }
        }
        if !slugs.is_empty() {
            let mut s = format!("Plugin: {ok_p} khớp bản gốc wordpress.org, {mod_p} bị sửa");
            if !custom.is_empty() {
                s.push_str(&format!(", {} không có trên wordpress.org (đã quét bằng luật: {})", custom.len(), custom.join(", ")));
            }
            if unchecked > 0 {
                s.push_str(&format!(", {unchecked} chưa kiểm được checksum (quét bằng luật)"));
            }
            out.overview.push(s);
        }
    }
    out
}

/// slug → phiên bản của từng plugin trong wp-content/plugins/ (đọc header "Plugin Name:"/"Version:").
fn re_header(mine: &[&SourceFile], p: &Project, prefix: &str, slugs: &mut BTreeMap<String, Option<String>>) {
    let name = regex::Regex::new(r"(?m)^[ \t/*#@]*Plugin Name:").unwrap();
    let ver = regex::Regex::new(r"(?m)^[ \t/*#@]*Version:\s*([0-9][^\s*]*)").unwrap();
    for f in mine {
        let local = p.local(&f.rel);
        let Some(rest) = local.strip_prefix(prefix) else { continue };
        let mut parts = rest.split('/');
        let (Some(slug), Some(file), None) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if f.ext() != "php" || file.is_empty() {
            continue;
        }
        let head = &f.content[..f.content.len().min(8192)];
        if name.is_match(head) {
            slugs.insert(slug.to_string(), ver.captures(head).map(|c| c[1].to_string()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_formats() {
        let c = parse_core(r#"{"checksums":{"wp-login.php":"abc","wp-admin/index.php":"def"}}"#).unwrap();
        assert_eq!(c["wp-login.php"], vec!["abc"]);
        let c2 = parse_core(r#"{"checksums":{"6.5.3":{"wp-login.php":"abc"}}}"#).unwrap();
        assert_eq!(c2["wp-login.php"], vec!["abc"]);
        assert!(parse_core(r#"{"checksums":false}"#).is_none());
        let p = parse_plugin(r#"{"files":{"a.php":{"md5":"x","sha256":"y"},"b.php":{"md5":["m","n"]}}}"#).unwrap();
        assert_eq!(p["b.php"], vec!["m", "n"]);
        assert!(!safe_token("../x"));
    }
}
