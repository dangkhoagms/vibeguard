//! Xác minh chủ site (DESIGN.md mục 4.10): file `/.well-known/vibeguard-<mã>.txt` chứa đúng mã.
//! Kết quả có hiệu lực 24 giờ cho đúng host đó (subdomain xác minh riêng).
//! localhost, *.localhost và *.test không cần xác minh (máy dev).

use crate::web::http::{Http, is_loopback_host};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

pub const VALID_SECS: u64 = 24 * 3600;

#[derive(Debug, Default, Serialize, Deserialize)]
struct Store {
    hosts: BTreeMap<String, Entry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    code: String,
    created: u64,
    verified_at: Option<u64>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn store_path() -> PathBuf {
    if let Ok(p) = std::env::var("VIBEGUARD_HOME") {
        return PathBuf::from(p).join("verify.json");
    }
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".vibeguard").join("verify.json")
}

fn load() -> Store {
    std::fs::read_to_string(store_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save(s: &Store) -> Result<()> {
    let p = store_path();
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&p, serde_json::to_string_pretty(s)?).with_context(|| format!("không ghi được {}", p.display()))
}

fn new_code() -> String {
    // Mã không cần bí mật tuyệt đối, chỉ cần không đoán trước: lấy từ bộ sinh ngẫu nhiên của hệ điều hành qua RandomState.
    use std::hash::{BuildHasher, Hasher};
    let mut out = String::new();
    for i in 0..2u64 {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(now() ^ i);
        h.write_u128(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
        out += &format!("{:016x}", h.finish());
    }
    out
}

/// Host không cần xác minh (máy dev).
pub fn is_dev_host(host: &str) -> bool {
    is_loopback_host(host) || host.ends_with(".test")
}

pub fn host_key(u: &Url) -> String {
    match u.port() {
        Some(p) => format!("{}:{p}", u.host_str().unwrap_or("")),
        None => u.host_str().unwrap_or("").to_ascii_lowercase(),
    }
}

/// Site đã được xác minh trong 24 giờ qua?
pub fn is_verified(u: &Url) -> bool {
    if u.host_str().is_some_and(is_dev_host) {
        return true;
    }
    let s = load();
    s.hosts.get(&host_key(u)).and_then(|e| e.verified_at).is_some_and(|t| now().saturating_sub(t) < VALID_SECS)
}

pub fn file_url(u: &Url, code: &str) -> Url {
    let mut x = u.clone();
    x.set_path(&format!("/.well-known/vibeguard-{code}.txt"));
    x.set_query(None);
    x.set_fragment(None);
    x
}

pub enum VerifyOutcome {
    DevHost,
    Verified { until: u64 },
    Pending { file_url: Url, code: String, reason: String },
}

/// Lấy (hoặc tạo) mã cho host rồi kiểm file. Gọi lại lệnh sau khi đã đặt file.
pub fn verify(u: &Url) -> Result<VerifyOutcome> {
    let host = u.host_str().context("URL thiếu tên miền")?;
    if is_dev_host(host) {
        return Ok(VerifyOutcome::DevHost);
    }
    let key = host_key(u);
    let mut s = load();
    let entry = s.hosts.entry(key.clone()).or_insert_with(|| Entry { code: new_code(), created: now(), verified_at: None }).clone();
    save(&s)?;
    let furl = file_url(u, &entry.code);
    let mut http = Http::new(2, Duration::from_millis(0));
    let reason = match http.get(&furl, 4096, &[]) {
        Ok(r) if r.status == 200 && r.text().contains(&entry.code) => {
            let t = now();
            s.hosts.get_mut(&key).unwrap().verified_at = Some(t);
            save(&s)?;
            return Ok(VerifyOutcome::Verified { until: t + VALID_SECS });
        }
        Ok(r) if r.status == 200 => "file có nhưng nội dung không chứa mã".to_string(),
        Ok(r) => format!("server trả mã {}", r.status),
        Err(e) => format!("không tải được: {e}"),
    };
    Ok(VerifyOutcome::Pending { file_url: furl, code: entry.code, reason })
}
