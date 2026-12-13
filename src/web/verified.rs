//! Mức 2: kiểm chủ động, chỉ chạy sau khi `vibeguard verify` thành công (DESIGN.md mục 4.10).
//! Không gửi payload tấn công, không dùng secret tìm thấy, không lưu dữ liệu đọc được.

use super::WebResult;
use super::analyze::{JsInfo, Stack};
use super::http::Http;
use crate::ruledb::Hit;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;
use url::Url;

/// (đường dẫn, kiểu nội dung mong đợi). Chỉ đọc vài byte đầu để xác nhận, không tải hết.
const SENSITIVE: &[(&str, Sig)] = &[
    ("/.env", Sig::Env),
    ("/.env.local", Sig::Env),
    ("/.env.production", Sig::Env),
    ("/.env.backup", Sig::Env),
    ("/.env.bak", Sig::Env),
    ("/.git/HEAD", Sig::GitHead),
    ("/.git/config", Sig::GitConfig),
    ("/.svn/entries", Sig::Svn),
    ("/.hg/hgrc", Sig::Hg),
    ("/.DS_Store", Sig::DsStore),
    ("/wp-config.php.bak", Sig::PhpConfig),
    ("/wp-config.php~", Sig::PhpConfig),
    ("/wp-config.php.save", Sig::PhpConfig),
    ("/wp-config.php.old", Sig::PhpConfig),
    ("/wp-config.old", Sig::PhpConfig),
    ("/wp-config.txt", Sig::PhpConfig),
    ("/config.php.bak", Sig::PhpConfig),
    ("/backup.zip", Sig::Zip),
    ("/site.zip", Sig::Zip),
    ("/www.zip", Sig::Zip),
    ("/public_html.zip", Sig::Zip),
    ("/backup.tar.gz", Sig::Gzip),
    ("/backup.sql", Sig::Sql),
    ("/db.sql", Sig::Sql),
    ("/database.sql", Sig::Sql),
    ("/dump.sql", Sig::Sql),
    ("/phpinfo.php", Sig::PhpInfo),
    ("/info.php", Sig::PhpInfo),
    ("/server-status", Sig::ServerStatus),
    ("/server-info", Sig::ServerStatus),
    ("/.htpasswd", Sig::Htpasswd),
    ("/.npmrc", Sig::Npmrc),
    ("/docker-compose.yml", Sig::Compose),
    ("/storage/logs/laravel.log", Sig::Log),
    ("/wp-content/debug.log", Sig::Log),
    ("/debug.log", Sig::Log),
    ("/error_log", Sig::Log),
    ("/sftp-config.json", Sig::Sftp),
    ("/.vscode/sftp.json", Sig::Sftp),
    ("/id_rsa", Sig::PrivKey),
    ("/.aws/credentials", Sig::Aws),
];

#[derive(Debug, Clone, Copy)]
enum Sig {
    Env,
    GitHead,
    GitConfig,
    Svn,
    Hg,
    DsStore,
    PhpConfig,
    Zip,
    Gzip,
    Sql,
    PhpInfo,
    ServerStatus,
    Htpasswd,
    Npmrc,
    Compose,
    Log,
    Sftp,
    PrivKey,
    Aws,
}

fn matches_sig(sig: Sig, body: &[u8]) -> bool {
    let t = String::from_utf8_lossy(body);
    let html = t.trim_start().to_ascii_lowercase().starts_with("<!doctype") || t.trim_start().to_ascii_lowercase().starts_with("<html");
    match sig {
        Sig::Env => !html && t.lines().any(|l| {
            let l = l.trim();
            l.split_once('=').is_some_and(|(k, _)| !k.is_empty() && k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
        }),
        Sig::GitHead => t.starts_with("ref: ") || (t.trim().len() == 40 && t.trim().chars().all(|c| c.is_ascii_hexdigit())),
        Sig::GitConfig => t.contains("[core]"),
        Sig::Svn => !html && t.trim_start().chars().next().is_some_and(|c| c.is_ascii_digit()),
        Sig::Hg => t.contains("[paths]") || t.contains("[ui]"),
        Sig::DsStore => body.starts_with(&[0, 0, 0, 1, b'B', b'u', b'd', b'1']),
        Sig::PhpConfig => t.contains("DB_PASSWORD") || t.contains("DB_NAME") || (t.contains("<?php") && !html),
        Sig::Zip => body.starts_with(b"PK\x03\x04"),
        Sig::Gzip => body.starts_with(&[0x1f, 0x8b]),
        Sig::Sql => !html && (t.contains("CREATE TABLE") || t.contains("INSERT INTO") || t.contains("-- MySQL dump") || t.contains("PostgreSQL database dump")),
        Sig::PhpInfo => t.contains("phpinfo()") || t.contains("PHP Version") && t.contains("<title>PHP"),
        Sig::ServerStatus => t.contains("Apache Server Status") || t.contains("Apache Server Information"),
        Sig::Htpasswd => !html && t.lines().next().is_some_and(|l| l.contains(":$") || l.contains(":{SHA}")),
        Sig::Npmrc => t.contains("_authToken") || t.contains("_auth="),
        Sig::Compose => !html && t.contains("services:"),
        Sig::Log => !html && (t.contains("Stack trace") || t.contains(".ERROR:") || t.contains("PHP Warning") || t.contains("PHP Fatal") || t.contains("PHP Notice")),
        Sig::Sftp => !html && t.contains("\"host\"") && (t.contains("\"password\"") || t.contains("\"user")),
        Sig::PrivKey => t.contains("PRIVATE KEY-----"),
        Sig::Aws => t.contains("aws_access_key_id"),
    }
}

const DIR_LISTING: &[&str] = &["/uploads/", "/wp-content/uploads/", "/static/", "/backup/", "/files/"];

const DB_PORTS: &[(u16, &str)] = &[
    (3306, "MySQL/MariaDB"),
    (5432, "PostgreSQL"),
    (27017, "MongoDB"),
    (6379, "Redis"),
    (9200, "Elasticsearch"),
    (5984, "CouchDB"),
    (11211, "Memcached"),
    (1433, "SQL Server"),
];

fn path_url(base: &Url, p: &str) -> Url {
    let mut u = base.clone();
    u.set_path(p);
    u.set_query(None);
    u.set_fragment(None);
    u
}

pub fn run(base: &Url, stack: &Stack, js: &JsInfo, http: &mut Http, res: &mut WebResult) {
    let b = base.as_str();

    // File nhạy cảm
    for (p, sig) in SENSITIVE {
        let u = path_url(base, p);
        match http.get(&u, 1024, &[]) {
            Ok(r) if r.status == 200 && matches_sig(*sig, &r.body) => {
                res.hits.push(Hit::new("WEBV-SENSITIVE-FILE", u.as_str(), None, format!("GET {p} → 200, nội dung đúng dạng file thật")));
            }
            Ok(_) => {}
            Err(e) => {
                res.skipped.push(format!("dừng kiểm file nhạy cảm: {e}"));
                break;
            }
        }
    }

    // Liệt kê thư mục
    for p in DIR_LISTING {
        let u = path_url(base, p);
        if let Ok(r) = http.get(&u, 4096, &[]) {
            let t = r.text();
            if r.status == 200 && (t.contains("<title>Index of /") || t.contains("<h1>Index of /") || t.contains("Directory listing for /")) {
                res.hits.push(Hit::new("WEBV-DIR-LISTING", u.as_str(), None, format!("GET {p} → danh sách file")));
            }
        }
    }

    // WordPress
    if stack.has("WordPress") {
        let u = path_url(base, "/wp-json/wp/v2/users");
        if let Ok(r) = http.get(&u, 64 * 1024, &[])
            && r.status == 200
            && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&r.body)
            && let Some(arr) = v.as_array()
            && arr.iter().any(|x| x.get("slug").is_some())
        {
            // Không ghi tên người dùng vào báo cáo, chỉ ghi số lượng.
            res.hits.push(Hit::new("WEBV-WP-USERS", u.as_str(), None, format!("trả về {} tài khoản kèm slug (tên đăng nhập)", arr.len())));
        }
        let mut a = path_url(base, "/");
        a.set_query(Some("author=1"));
        if let Ok(r) = http.get(&a, 1024, &[])
            && r.is_redirect()
            && r.location().is_some_and(|l| l.path().contains("/author/"))
        {
            res.hits.push(Hit::new("WEBV-WP-USERS", a.as_str(), None, "?author=1 chuyển hướng tới /author/<tên>/"));
        }
        let x = path_url(base, "/xmlrpc.php");
        let body = "<?xml version=\"1.0\"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>";
        if let Ok(r) = http.post(&x, 64 * 1024, &[("Content-Type", "text/xml")], body)
            && r.status == 200
            && r.text().contains("system.multicall")
        {
            res.hits.push(Hit::new("WEBV-WP-XMLRPC", x.as_str(), None, "system.listMethods có system.multicall"));
        }
    }

    // Supabase: chỉ đọc 1 dòng, chỉ ghi "đọc được / bị chặn"
    if let (Some(surl), Some(key)) = (js.supabase_urls.iter().next(), js.supabase_anon_keys.iter().next()) {
        for t in js.supabase_tables.iter().take(20) {
            let Ok(u) = Url::parse(&format!("{surl}/rest/v1/{t}?select=*&limit=1")) else { continue };
            let auth = format!("Bearer {key}");
            let hs: Vec<(&str, &str)> = if key.starts_with("eyJ") {
                vec![("apikey", key.as_str()), ("Authorization", auth.as_str())]
            } else {
                vec![("apikey", key.as_str())]
            };
            if let Ok(r) = http.get(&u, 8192, &hs)
                && r.status == 200
                && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&r.body)
                && v.as_array().is_some_and(|a| !a.is_empty())
            {
                res.hits.push(Hit::new("WEBV-SUPABASE-RLS", &format!("{surl}/rest/v1/{t}"), None, format!("bảng `{t}`: đọc được bằng anon key (không lưu dữ liệu)")));
            }
        }
    }

    // Firebase
    for db in js.firebase_db_urls.iter().take(3) {
        let Ok(u) = Url::parse(&format!("{db}/.json?shallow=true")) else { continue };
        if let Ok(r) = http.get(&u, 4096, &[])
            && r.status == 200
            && r.text().trim() != "null"
        {
            res.hits.push(Hit::new("WEBV-FIREBASE-OPEN", db, None, "Realtime Database: GET /.json?shallow=true đọc được không cần đăng nhập"));
        }
    }
    if let Some(p) = js.firebase_projects.iter().next() {
        for c in js.firestore_collections.iter().take(10) {
            let Ok(u) = Url::parse(&format!("https://firestore.googleapis.com/v1/projects/{p}/databases/(default)/documents/{c}?pageSize=1")) else { continue };
            if let Ok(r) = http.get(&u, 8192, &[])
                && r.status == 200
                && r.text().contains("\"documents\"")
            {
                res.hits.push(Hit::new("WEBV-FIREBASE-OPEN", &format!("firestore:{p}/{c}"), None, format!("collection `{c}`: đọc được không cần đăng nhập")));
            }
        }
    }

    // CORS: trang gốc và vài endpoint /api/ cùng site
    let evil = "https://evil.example";
    let mut targets = vec![base.clone()];
    targets.extend(
        js.api_paths
            .iter()
            .filter(|p| p.starts_with("/api/") && !p.contains('{') && !p.contains('$') && !p.contains(':'))
            .take(5)
            .map(|p| path_url(base, p)),
    );
    for t in targets {
        if let Ok(r) = http.get(&t, 1024, &[("Origin", evil)]) {
            let acao = r.header("access-control-allow-origin").unwrap_or("");
            let acac = r.header("access-control-allow-credentials").unwrap_or("").eq_ignore_ascii_case("true");
            if acao == evil && acac {
                res.hits.push(Hit::new("WEBV-CORS", t.as_str(), None, format!("Origin: {evil} → Access-Control-Allow-Origin: {acao}, Allow-Credentials: true")));
            }
        }
    }

    // Cổng database: mở rồi đóng kết nối TCP, không gửi dữ liệu
    let host = base.host_str().unwrap_or("");
    let addrs: Vec<IpAddr> = (host, 0).to_socket_addrs().map(|a| a.map(|s| s.ip()).collect()).unwrap_or_default();
    match addrs.iter().find(|ip| !ip.is_loopback()) {
        None if !addrs.is_empty() => res.skipped.push("cổng database: bỏ qua vì địa chỉ là localhost".into()),
        None => res.skipped.push("cổng database: không phân giải được tên miền".into()),
        Some(ip) => {
            for (port, name) in DB_PORTS {
                if TcpStream::connect_timeout(&SocketAddr::new(*ip, *port), Duration::from_secs(3)).is_ok() {
                    res.hits.push(Hit::new("WEBV-DB-PORT", &format!("{ip}:{port}"), None, format!("{name} ({port}) nhận kết nối từ internet")));
                }
            }
        }
    }
    if res.notes.iter().all(|n| !n.contains("probe-auth")) {
        res.skipped.push("WEBV-AUTH (thử form đăng nhập): cần `vibeguard probe-auth`, chưa có ở bản dựng này".into());
    }
    let _ = b;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures() {
        assert!(matches_sig(Sig::Env, b"APP_KEY=base64:abc\nDB_PASSWORD=x\n"));
        assert!(!matches_sig(Sig::Env, b"<!DOCTYPE html><html>APP=1"));
        assert!(matches_sig(Sig::GitHead, b"ref: refs/heads/main\n"));
        assert!(!matches_sig(Sig::GitHead, b"<html>Not found</html>"));
        assert!(matches_sig(Sig::Zip, b"PK\x03\x04rest"));
        assert!(matches_sig(Sig::Sql, b"-- MySQL dump 10.13\nCREATE TABLE"));
    }
}
