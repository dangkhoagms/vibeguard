//! Test `vibeguard web` với một website giả chạy trên 127.0.0.1 (DESIGN.md mục 7):
//! mức 1 không gửi request ngoài danh sách cho phép, không vượt ngân sách; mức 2 bắt lỗi chủ động.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use vibeguard::i18n::Lang;
use vibeguard::testkeys::{fake_jwt, stripe_live_key};
use vibeguard::web::{self, WebOptions};

struct Site {
    base: String,
    hits: Arc<Mutex<Vec<String>>>,
}

fn route(path: &str, origin: Option<&str>, many_pages: bool) -> (u16, &'static str, String, Vec<(String, String)>) {
    let html = "text/html; charset=utf-8";
    let js = "application/javascript";
    let mut extra = vec![];
    let p = path.split('?').next().unwrap_or(path);
    if many_pages && p.starts_with("/p/") || many_pages && p == "/" {
        let links: String = (0..200).map(|i| format!("<a href=\"/p/{i}\">{i}</a>")).collect();
        return (200, html, format!("<html><body>{links}</body></html>"), extra);
    }
    let body = match p {
        "/" => {
            extra.push(("Set-Cookie".into(), "session_id=abc; Path=/".into()));
            extra.push(("X-Powered-By".into(), "PHP/7.4.3".into()));
            r#"<html><head><meta name="generator" content="WordPress 6.1.1">
<script src="/static/jquery-3.4.1.min.js"></script>
<script src="/static/app.js"></script></head>
<body><a href="/about">About</a> <a href="/admin/secret">Admin</a> <a href="https://other.example/x">x</a>
<a href="/logout">Đăng xuất</a>
<form action="/login" method="get"><input name="u"><input type="password" name="p"></form>
</body></html>"#
                .to_string()
        }
        "/about" => "<html><body><h1>About</h1><p>Traceback (most recent call last):</p></body></html>".to_string(),
        "/robots.txt" => return (200, "text/plain", "User-agent: *\nDisallow: /admin\n".into(), extra),
        "/static/jquery-3.4.1.min.js" => return (200, js, "/*! jQuery v3.4.1 */".into(), extra),
        "/static/app.js" => {
            let b = format!(
                "const sb=createClient('https://abcdefghijklmnopqrst.supabase.co','{}');sb.from('orders').select();\nconst stripe='{}';fetch('/api/orders');\n//# sourceMappingURL=app.js.map\n",
                fake_jwt("anon"),
                stripe_live_key()
            );
            return (200, js, b, extra);
        }
        "/static/app.js.map" => return (200, "application/json", "{\"version\":3,\"sources\":[\"src/App.tsx\"]}".into(), extra),
        // Chỉ được tải ở mức 2:
        "/.env" => return (200, "text/plain", "APP_KEY=base64:xyz\nDB_PASSWORD=secret\n".into(), extra),
        "/uploads/" => "<html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1></body></html>".into(),
        "/api/orders" => {
            if let Some(o) = origin {
                extra.push(("Access-Control-Allow-Origin".into(), o.to_string()));
                extra.push(("Access-Control-Allow-Credentials".into(), "true".into()));
            }
            return (200, "application/json", "[]".into(), extra);
        }
        _ => return (404, html, "<html><body>not found</body></html>".into(), extra),
    };
    (200, html, body, extra)
}

fn start_site(many_pages: bool) -> Site {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}/", l.local_addr().unwrap().port());
    let hits = Arc::new(Mutex::new(Vec::new()));
    let h2 = hits.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut first = String::new();
            if r.read_line(&mut first).is_err() {
                continue;
            }
            let mut origin = None;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("origin:") {
                    origin = Some(v.trim().to_string());
                }
            }
            let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
            h2.lock().unwrap().push(path.clone());
            let (st, ct, body, extra) = route(&path, origin.as_deref(), many_pages);
            let mut resp = format!("HTTP/1.1 {st} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
            for (k, v) in extra {
                resp += &format!("{k}: {v}\r\n");
            }
            resp += "\r\n";
            let _ = s.write_all(resp.as_bytes());
            let _ = s.write_all(body.as_bytes());
        }
    });
    Site { base, hits }
}

fn rules(res: &web::WebResult) -> Vec<&'static str> {
    let mut v: Vec<_> = res.hits.iter().map(|h| h.rule_id).collect();
    v.sort();
    v.dedup();
    v
}

#[test]
fn level1_passive() {
    let site = start_site(false);
    let res = web::run(&WebOptions { url: site.base.clone(), verified: false, lang: Lang::Vi, max_pages: 50 }).unwrap();
    assert_eq!(res.level, 1);
    let r = rules(&res);
    for want in [
        "WEB-NO-HTTPS",
        "WEB-HEADERS",
        "WEB-COOKIE-FLAGS",
        "WEB-VERSION-DISCLOSURE",
        "WEB-STACK-VULNERABLE",
        "WEB-LOGIN-FORM",
        "WEB-JS-LIB-OLD",
        "WEB-JS-SECRET",
        "WEB-SOURCEMAP-PUBLIC",
        "WEB-ERROR-LEAK",
        "WEB-API-HINT",
        "WEB-SECURITY-TXT",
    ] {
        assert!(r.contains(&want), "thiếu {want}: {r:?}");
    }
    assert!(!r.iter().any(|x| x.starts_with("WEBV-")), "mức 1 không được có kiểm chủ động: {r:?}");

    // Chỉ những request người truy cập bình thường cũng gửi.
    let paths = site.hits.lock().unwrap().clone();
    let allowed = ["/robots.txt", "/", "/about", "/static/jquery-3.4.1.min.js", "/static/app.js", "/static/app.js.map", "/.well-known/security.txt"];
    for p in &paths {
        assert!(allowed.contains(&p.as_str()), "mức 1 gửi request ngoài danh sách: {p} (tất cả: {paths:?})");
    }
    assert!(!paths.iter().any(|p| p.starts_with("/admin")), "không tôn trọng robots.txt");
    assert!(!paths.iter().any(|p| p == "/logout"));
    // Secret không lộ nguyên vẹn trong báo cáo.
    let secret = stripe_live_key();
    assert!(res.hits.iter().all(|h| !h.snippet.contains(&secret)));
    // Không gọi Supabase ở mức 1.
    assert!(res.requests.iter().all(|e| !e.url.contains("supabase.co")));
}

#[test]
fn level1_budget() {
    let site = start_site(true);
    let res = web::run(&WebOptions { url: site.base.clone(), verified: false, lang: Lang::Vi, max_pages: 500 }).unwrap();
    assert!(res.pages <= web::MAX_PAGES, "tải {} trang", res.pages);
    let n = site.hits.lock().unwrap().len();
    assert!(n <= web::MAX_PAGES + web::MAX_ASSETS + web::FIXED_EXTRA, "gửi {n} request");
}

#[test]
fn level2_on_localhost() {
    let site = start_site(false);
    let res = web::run(&WebOptions { url: site.base.clone(), verified: true, lang: Lang::Vi, max_pages: 50 }).unwrap();
    assert_eq!(res.level, 2);
    let r = rules(&res);
    for want in ["WEBV-SENSITIVE-FILE", "WEBV-DIR-LISTING", "WEBV-CORS"] {
        assert!(r.contains(&want), "thiếu {want}: {r:?}");
    }
    // Chỉ /.env là file nhạy cảm thật; các đường dẫn khác trả 404.
    assert_eq!(res.hits.iter().filter(|h| h.rule_id == "WEBV-SENSITIVE-FILE").count(), 1);
    let lvl2 = site.hits.lock().unwrap().len();
    assert!(lvl2 <= web::MAX_PAGES + web::MAX_ASSETS + web::FIXED_EXTRA + web::MAX_LEVEL2);
}

#[test]
fn level2_refused_without_verification() {
    // Tên miền thật chưa xác minh: phải từ chối trước khi gửi request nào.
    let tmp = tempfile::tempdir().unwrap();
    // SAFETY: test chạy trong tiến trình riêng của file test này; biến chỉ đổi chỗ lưu trạng thái xác minh.
    unsafe { std::env::set_var("VIBEGUARD_HOME", tmp.path()) };
    let err = web::run(&WebOptions { url: "https://chua-xac-minh.example".into(), verified: true, lang: Lang::Vi, max_pages: 1 })
        .unwrap_err();
    assert!(format!("{err}").contains("chưa được xác minh"));
}
