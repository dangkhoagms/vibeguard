//! Phân tích thuần (không gửi request): header, HTML, JavaScript. Test được bằng dữ liệu mẫu.

use crate::finding::{Severity, mask_secret};
use crate::ruledb::Hit;
use crate::rules::secrets::{find_keys, jwt_role};
use regex::Regex;
use scraper::{Html, Selector};
use std::collections::BTreeSet;
use std::sync::LazyLock;
use url::Url;

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).unwrap());
    };
}

/// Nền tảng nhận ra từ bên ngoài, kèm căn cứ.
#[derive(Debug, Default, Clone)]
pub struct Stack {
    /// (tên, phiên bản nếu có, căn cứ)
    pub items: Vec<(String, Option<String>, String)>,
}

impl Stack {
    pub fn add(&mut self, name: &str, version: Option<String>, evidence: &str) {
        if let Some(it) = self.items.iter_mut().find(|i| i.0 == name) {
            if it.1.is_none() && version.is_some() {
                it.1 = version;
                it.2 = evidence.to_string();
            }
            return;
        }
        self.items.push((name.to_string(), version, evidence.to_string()));
    }
    pub fn has(&self, name: &str) -> bool {
        self.items.iter().any(|i| i.0 == name)
    }
    pub fn describe(&self) -> String {
        if self.items.is_empty() {
            return "-".into();
        }
        self.items
            .iter()
            .map(|(n, v, e)| match v {
                Some(v) => format!("{n} {v} ({e})"),
                None => format!("{n} ({e})"),
            })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

// ───────────────────────── Header ─────────────────────────

const SESSION_HINTS: &[&str] = &[
    "sess", "sid", "auth", "token", "jwt", "login", "remember", "connect.sid", "phpsessid", "laravel_session",
    "wordpress_logged_in", "wordpress_sec", "_session", "access", "refresh",
];

pub fn analyze_headers(url: &Url, headers: &[(String, String)], site_https: bool, stack: &mut Stack, out: &mut Vec<Hit>) {
    let h = |n: &str| headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str());
    let u = url.as_str();

    if url.scheme() == "https" && h("strict-transport-security").is_none() {
        out.push(Hit::new("WEB-NO-HSTS", u, None, "Strict-Transport-Security: (không có)"));
    }
    let mut missing = Vec::new();
    let csp = h("content-security-policy");
    if csp.is_none() {
        missing.push("Content-Security-Policy");
    }
    if h("x-frame-options").is_none() && !csp.is_some_and(|c| c.contains("frame-ancestors")) {
        missing.push("X-Frame-Options / frame-ancestors");
    }
    if h("x-content-type-options").is_none() {
        missing.push("X-Content-Type-Options");
    }
    if h("referrer-policy").is_none() {
        missing.push("Referrer-Policy");
    }
    if !missing.is_empty() {
        out.push(Hit::new("WEB-HEADERS", u, None, format!("thiếu: {}", missing.join(", "))));
    }

    // Cookie phiên
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let name = v.split('=').next().unwrap_or("").trim().to_string();
        let lname = name.to_ascii_lowercase();
        let attrs = v.to_ascii_lowercase();
        fingerprint_cookie(&lname, stack);
        if lname.contains("csrf") || lname.contains("xsrf") {
            continue;
        }
        if !SESSION_HINTS.iter().any(|s| lname.contains(s)) {
            continue;
        }
        let mut miss = Vec::new();
        if !attrs.contains("httponly") {
            miss.push("HttpOnly");
        }
        if site_https && !attrs.split(';').any(|a| a.trim() == "secure") {
            miss.push("Secure");
        }
        if !attrs.contains("samesite") {
            miss.push("SameSite");
        }
        if !miss.is_empty() {
            out.push(Hit::new("WEB-COOKIE-FLAGS", u, None, format!("Set-Cookie: {name}=… (thiếu {})", miss.join(", "))));
        }
    }

    // Lộ phiên bản + nhận nền tảng
    re!(VER, r"\d+\.\d+(?:\.\d+)?");
    if let Some(p) = h("x-powered-by") {
        if VER.is_match(p) {
            out.push(Hit::new("WEB-VERSION-DISCLOSURE", u, None, format!("X-Powered-By: {p}")));
        }
        fingerprint_powered_by(p, stack);
    }
    if let Some(s) = h("server") {
        if VER.is_match(s) {
            out.push(Hit::new("WEB-VERSION-DISCLOSURE", u, None, format!("Server: {s}")));
        }
        let name = s.split('/').next().unwrap_or(s).trim();
        if !name.is_empty() {
            let ver = VER.find(s).map(|m| m.as_str().to_string());
            stack.add(&name.to_ascii_lowercase(), ver, "header Server");
        }
    }
    if let Some(g) = h("x-generator") {
        stack.add(g.split_whitespace().next().unwrap_or(g), VER.find(g).map(|m| m.as_str().into()), "header X-Generator");
    }
    if h("x-nextjs-cache").is_some() || h("x-nextjs-prerender").is_some() || h("x-nextjs-stale-time").is_some() {
        stack.add("Next.js", None, "header x-nextjs-*");
    }
    if h("x-vercel-id").is_some() {
        stack.add("Vercel", None, "header x-vercel-id");
    }
    if h("cf-ray").is_some() {
        stack.add("Cloudflare", None, "header cf-ray");
    }
    if h("x-shopid").is_some() || h("x-shopify-stage").is_some() {
        stack.add("Shopify", None, "header x-shopify");
    }
}

fn fingerprint_powered_by(p: &str, stack: &mut Stack) {
    re!(PHP, r"(?i)PHP/(\d+\.\d+(?:\.\d+)?)");
    if let Some(c) = PHP.captures(p) {
        stack.add("PHP", Some(c[1].to_string()), "header X-Powered-By");
    }
    let l = p.to_ascii_lowercase();
    if l.contains("next.js") {
        stack.add("Next.js", None, "header X-Powered-By");
    } else if l.contains("express") {
        stack.add("Express", None, "header X-Powered-By");
    } else if l.contains("asp.net") {
        stack.add("ASP.NET", None, "header X-Powered-By");
    } else if l.contains("nuxt") {
        stack.add("Nuxt", None, "header X-Powered-By");
    }
}

fn fingerprint_cookie(name: &str, stack: &mut Stack) {
    if name == "laravel_session" || name == "xsrf-token" && stack.has("PHP") {
        stack.add("Laravel", None, "cookie laravel_session");
    } else if name == "phpsessid" {
        stack.add("PHP", None, "cookie PHPSESSID");
    } else if name == "csrftoken" || name == "sessionid" {
        stack.add("Django", None, "cookie csrftoken/sessionid");
    } else if name == "connect.sid" {
        stack.add("Express", None, "cookie connect.sid");
    } else if name.starts_with("wordpress_") || name.starts_with("wp-") {
        stack.add("WordPress", None, "cookie wordpress_*");
    } else if name.starts_with("_shopify") {
        stack.add("Shopify", None, "cookie _shopify");
    }
}

// ───────────────────────── HTML ─────────────────────────

#[derive(Debug, Default)]
pub struct HtmlInfo {
    pub links: Vec<Url>,
    pub scripts: Vec<Url>,
    pub styles: Vec<Url>,
    pub inline_scripts: Vec<String>,
}

macro_rules! sel {
    ($name:ident, $s:expr) => {
        static $name: LazyLock<Selector> = LazyLock::new(|| Selector::parse($s).unwrap());
    };
}
sel!(S_A, "a[href]");
sel!(S_SCRIPT, "script");
sel!(S_LINK, "link[href]");
sel!(S_META_GEN, "meta[name=generator], meta[name=Generator]");
sel!(S_FORM, "form");
sel!(S_PASSWORD, "input[type=password], input[type=PASSWORD]");
sel!(S_HIDDEN, "input[type=hidden]");
sel!(S_IFRAME, "iframe[src]");

const ERROR_SIGNS: &[(&str, &str)] = &[
    ("Whoops, looks like something went wrong", "Laravel"),
    ("Ignition", "Laravel Ignition"),
    ("Traceback (most recent call last)", "Python"),
    ("Werkzeug Debugger", "Flask/Werkzeug"),
    ("You're seeing this error because you have <code>DEBUG = True</code>", "Django debug"),
    ("SQLSTATE[", "PDO/SQL"),
    ("You have an error in your SQL syntax", "MySQL"),
    ("Warning</b>:  mysqli", "PHP mysqli"),
    ("<b>Fatal error</b>:", "PHP"),
    ("<b>Parse error</b>:", "PHP"),
    ("<b>Warning</b>:", "PHP"),
    ("Stack trace:", "stack trace"),
    ("Microsoft OLE DB Provider", "ASP"),
    ("Server Error in '/' Application", "ASP.NET"),
    ("at Object.<anonymous>", "Node.js"),
    ("ORA-0", "Oracle"),
    ("PG::SyntaxError", "PostgreSQL"),
];

pub fn analyze_html(page: &Url, html: &str, site_https: bool, stack: &mut Stack, out: &mut Vec<Hit>) -> HtmlInfo {
    let doc = Html::parse_document(html);
    let mut info = HtmlInfo::default();
    let u = page.as_str();
    let page_https = page.scheme() == "https";

    for a in doc.select(&S_A) {
        if let Some(h) = a.value().attr("href")
            && let Ok(mut l) = page.join(h.trim())
        {
            l.set_fragment(None);
            if matches!(l.scheme(), "http" | "https") {
                info.links.push(l);
            }
        }
    }
    for s in doc.select(&S_SCRIPT) {
        match s.value().attr("src") {
            Some(src) => {
                if let Ok(l) = page.join(src.trim()) {
                    if page_https && l.scheme() == "http" {
                        out.push(Hit::new("WEB-MIXED-CONTENT", u, None, format!("<script src=\"{l}\">")));
                    }
                    info.scripts.push(l);
                }
            }
            None => {
                let t: String = s.text().collect();
                if !t.trim().is_empty() {
                    info.inline_scripts.push(t);
                }
            }
        }
    }
    for l in doc.select(&S_LINK) {
        let rel = l.value().attr("rel").unwrap_or("").to_ascii_lowercase();
        if let Some(h) = l.value().attr("href")
            && let Ok(x) = page.join(h.trim())
        {
            if rel.contains("stylesheet") {
                if page_https && x.scheme() == "http" {
                    out.push(Hit::new("WEB-MIXED-CONTENT", u, None, format!("<link rel=stylesheet href=\"{x}\">")));
                }
                info.styles.push(x);
            } else if rel.contains("modulepreload") || (rel.contains("preload") && l.value().attr("as") == Some("script")) {
                info.scripts.push(x);
            }
        }
    }
    for f in doc.select(&S_IFRAME) {
        if let Some(src) = f.value().attr("src")
            && page_https
            && src.trim().starts_with("http://")
        {
            out.push(Hit::new("WEB-MIXED-CONTENT", u, None, format!("<iframe src=\"{}\">", src.trim())));
        }
    }

    // Thẻ generator
    for m in doc.select(&S_META_GEN) {
        if let Some(c) = m.value().attr("content") {
            re!(VER, r"(\d+\.\d+(?:\.\d+)?)");
            let ver = VER.captures(c).map(|x| x[1].to_string());
            let name = c.split_whitespace().next().unwrap_or(c);
            stack.add(name, ver.clone(), "thẻ meta generator");
            if ver.is_some() {
                out.push(Hit::new("WEB-VERSION-DISCLOSURE", u, None, format!("<meta name=\"generator\" content=\"{c}\">")));
            }
        }
    }
    fingerprint_html(html, stack);

    // Form đăng nhập
    for form in doc.select(&S_FORM) {
        let Some(pw) = form.select(&S_PASSWORD).next() else { continue };
        let method = form.value().attr("method").map(|m| m.trim().to_ascii_lowercase());
        let action = form.value().attr("action").map(str::trim).filter(|a| !a.is_empty() && !a.starts_with("javascript:"));
        let target = action.and_then(|a| page.join(a).ok()).unwrap_or_else(|| page.clone());
        let mut problems = Vec::new();
        if target.scheme() == "http" && !crate::web::http::is_loopback_host(target.host_str().unwrap_or("")) || (site_https && target.scheme() == "http") {
            problems.push(format!("gửi mật khẩu qua HTTP ({target})"));
        }
        // Form không có action và method thường do JavaScript xử lý: không kết luận GET.
        let js_handled = action.is_none() && method.is_none();
        if !js_handled && method.as_deref().unwrap_or("get") == "get" {
            problems.push("method=GET: mật khẩu nằm trên URL".into());
        }
        let has_csrf = form.select(&S_HIDDEN).any(|h| {
            let n = h.value().attr("name").unwrap_or("").to_ascii_lowercase();
            ["csrf", "xsrf", "_token", "nonce", "authenticity_token", "__requestverificationtoken", "form_key", "security"]
                .iter()
                .any(|k| n.contains(k))
        });
        let wp_login = target.path().ends_with("wp-login.php");
        if !js_handled && method.as_deref() == Some("post") && !has_csrf && !wp_login {
            problems.push("không thấy token CSRF trong form".into());
        }
        let onpaste = pw.value().attr("onpaste").unwrap_or("").to_ascii_lowercase();
        if onpaste.contains("return false") || onpaste.contains("preventdefault") {
            problems.push("chặn dán mật khẩu".into());
        }
        if !problems.is_empty() {
            let only_csrf = problems.len() == 1 && problems[0].contains("CSRF");
            let hit = Hit::new("WEB-LOGIN-FORM", u, None, problems.join("; "));
            out.push(if only_csrf { hit.medium().severity(Severity::Medium) } else { hit });
        }
    }

    // Lộ lỗi
    for (sig, what) in ERROR_SIGNS {
        if html.contains(sig) {
            out.push(Hit::new("WEB-ERROR-LEAK", u, None, format!("thấy dấu hiệu \"{sig}\"")).note(*what));
            break;
        }
    }

    // Secret trong script nội tuyến
    for s in &info.inline_scripts {
        js_secrets(u, s, out);
    }
    info
}

fn fingerprint_html(html: &str, stack: &mut Stack) {
    if html.contains("/wp-content/") || html.contains("/wp-includes/") {
        re!(WPVER, r"wp-includes/[^\x22'\s]+\?ver=(\d+\.\d+(?:\.\d+)?)");
        let v = WPVER.captures(html).map(|c| c[1].to_string());
        stack.add("WordPress", None, "đường dẫn /wp-content/");
        let _ = v; // ?ver= của wp-includes thường là phiên bản thư viện, không phải lõi: không dùng làm phiên bản WP.
    }
    if html.contains("/_next/static/") || html.contains("__NEXT_DATA__") {
        stack.add("Next.js", None, "đường dẫn /_next/");
    }
    if html.contains("/_nuxt/") {
        stack.add("Nuxt", None, "đường dẫn /_nuxt/");
    }
    if html.contains("cdn.shopify.com") {
        stack.add("Shopify", None, "cdn.shopify.com");
    }
    if html.contains("haravan.com") || html.contains("hstatic.net") {
        stack.add("Haravan", None, "hstatic.net / haravan.com");
    }
    if html.contains("csrfmiddlewaretoken") {
        stack.add("Django", None, "csrfmiddlewaretoken");
    }
    if html.contains("name=\"_token\"") || html.contains("name=\"csrf-token\"") {
        stack.add("Laravel", None, "token _token/csrf-token");
    }
    if html.contains("data-reactroot") || html.contains("id=\"root\"") && html.contains("type=\"module\"") {
        stack.add("React SPA", None, "khung #root + module script");
    }
    if html.contains("Joomla!") {
        stack.add("Joomla", None, "HTML");
    }
    if html.contains("Drupal.settings") || html.contains("/sites/default/files/") {
        stack.add("Drupal", None, "HTML");
    }
}

// ───────────────────────── JavaScript ─────────────────────────

#[derive(Debug, Default, Clone)]
pub struct JsInfo {
    pub sourcemap: Option<Url>,
    pub api_paths: BTreeSet<String>,
    pub supabase_urls: BTreeSet<String>,
    pub supabase_anon_keys: BTreeSet<String>,
    pub supabase_tables: BTreeSet<String>,
    pub firebase_db_urls: BTreeSet<String>,
    pub firebase_projects: BTreeSet<String>,
    pub firestore_collections: BTreeSet<String>,
}

impl JsInfo {
    pub fn merge(&mut self, o: JsInfo) {
        self.api_paths.extend(o.api_paths);
        self.supabase_urls.extend(o.supabase_urls);
        self.supabase_anon_keys.extend(o.supabase_anon_keys);
        self.supabase_tables.extend(o.supabase_tables);
        self.firebase_db_urls.extend(o.firebase_db_urls);
        self.firebase_projects.extend(o.firebase_projects);
        self.firestore_collections.extend(o.firestore_collections);
    }
}

re!(SOURCEMAP, r"(?m)^[ \t]*//[#@]\s*sourceMappingURL=([^\s'\x22]+)\s*$");
re!(API_PATH, r#"["'`](/(?:api|v1|v2|graphql|rest|wp-json|admin|backend)(?:/[A-Za-z0-9_\-.:{}$]*)*)["'`]"#);
re!(ABS_API, r#"["'`](https?://[A-Za-z0-9.\-]+(?::\d+)?/(?:api|v1|v2|graphql)(?:/[A-Za-z0-9_\-.]*)*)["'`]"#);
re!(SUPA_URL, r"https://([a-z0-9]{20})\.supabase\.co");
re!(SUPA_FROM, r#"\.from\(\s*["'`]([A-Za-z0-9_]{1,63})["'`]\s*\)"#);
re!(JWT, r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}");
re!(FB_DB, r"https://[a-z0-9\-]+(?:-default-rtdb)?\.(?:firebaseio\.com|[a-z0-9\-]+\.firebasedatabase\.app)");
re!(FB_PROJECT, r#"projectId\s*:\s*["']([a-z0-9\-]{4,40})["']"#);
re!(FS_COLLECTION, r#"(?:\bcollection\(\s*\w+\s*,\s*|\.collection\(\s*)["'`]([A-Za-z0-9_\-]{1,100})["'`]"#);

pub fn js_secrets(where_: &str, text: &str, out: &mut Vec<Hit>) {
    let mut seen = BTreeSet::new();
    for (i, line) in text.lines().enumerate() {
        // Bundle minify có dòng rất dài: chỉ quét tối đa 2 MB đã đọc, theo dòng.
        for k in find_keys(line) {
            if k.medium || !seen.insert(k.value.clone()) {
                continue;
            }
            out.push(
                Hit::new("WEB-JS-SECRET", where_, Some(i as u32 + 1), format!("{}: {}", k.kind, mask_secret(&k.value)))
                    .note(k.kind),
            );
        }
    }
}

pub fn analyze_js(url: &Url, text: &str, stack: &mut Stack, out: &mut Vec<Hit>) -> JsInfo {
    let mut info = JsInfo::default();
    let u = url.as_str();
    js_secrets(u, text, out);

    if let Some(c) = SOURCEMAP.captures(text) {
        let m = &c[1];
        if !m.starts_with("data:")
            && let Ok(x) = url.join(m)
        {
            info.sourcemap = Some(x);
        }
    }
    for c in API_PATH.captures_iter(text).take(200) {
        let p = c[1].to_string();
        if p.len() > 1 && p.len() < 120 {
            info.api_paths.insert(p);
        }
    }
    for c in ABS_API.captures_iter(text).take(50) {
        info.api_paths.insert(c[1].to_string());
    }
    for c in SUPA_URL.captures_iter(text) {
        info.supabase_urls.insert(format!("https://{}.supabase.co", &c[1]));
    }
    if !info.supabase_urls.is_empty() {
        for m in JWT.find_iter(text) {
            if jwt_role(m.as_str()).as_deref() == Some("anon") {
                info.supabase_anon_keys.insert(m.as_str().to_string());
            }
        }
        // Khoá mới dạng sb_publishable_… cũng là khoá công khai.
        re!(SB_PUB, r"\bsb_publishable_[A-Za-z0-9_\-]{20,}");
        for m in SB_PUB.find_iter(text) {
            info.supabase_anon_keys.insert(m.as_str().to_string());
        }
        for c in SUPA_FROM.captures_iter(text).take(50) {
            info.supabase_tables.insert(c[1].to_string());
        }
        stack.add("Supabase", None, "URL *.supabase.co trong JS");
    }
    for m in FB_DB.find_iter(text) {
        info.firebase_db_urls.insert(m.as_str().to_string());
    }
    for c in FB_PROJECT.captures_iter(text) {
        info.firebase_projects.insert(c[1].to_string());
    }
    if !info.firebase_projects.is_empty() || !info.firebase_db_urls.is_empty() {
        stack.add("Firebase", None, "cấu hình Firebase trong JS");
        for c in FS_COLLECTION.captures_iter(text).take(50) {
            info.firestore_collections.insert(c[1].to_string());
        }
    }
    // Phiên bản thư viện chỉ đọc từ file JS: banner trong CSS (vd. jQuery UI theme) không nói gì về phần JS.
    let is_css = url.path().to_ascii_lowercase().ends_with(".css");
    let from_text = if is_css { vec![] } else { libs_in_text(text) };
    for l in from_text.into_iter().chain(libs_in_url(url.as_str()).into_iter().filter(|_| !is_css)) {
        lib_hit(u, &l, out);
    }
    info
}

// ───────────────────────── Thư viện JS cũ ─────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub struct Lib {
    pub name: &'static str,
    pub version: String,
}

pub fn parse_ver(v: &str) -> Vec<u32> {
    v.split(['.', '-']).take(3).map(|p| p.parse().unwrap_or(0)).collect()
}

fn lt(a: &str, b: &str) -> bool {
    let (mut x, mut y) = (parse_ver(a), parse_ver(b));
    x.resize(3, 0);
    y.resize(3, 0);
    x < y
}

/// (tên, kiểm phiên bản có lỗ hổng, bản đã vá, mã lỗ hổng)
pub fn lib_advisory(l: &Lib) -> Option<(String, &'static str)> {
    let v = l.version.as_str();
    match l.name {
        "jQuery" if lt(v, "3.5.0") => Some(("3.5.0".into(), "CVE-2020-11022, CVE-2020-11023 (XSS)")),
        "jQuery UI" if lt(v, "1.13.2") => Some(("1.13.2".into(), "CVE-2021-41184, CVE-2022-31160 (XSS)")),
        "Bootstrap" if lt(v, "3.4.1") => Some(("3.4.1 hoặc 4.3.1+".into(), "CVE-2019-8331, CVE-2018-14042 (XSS)")),
        "Bootstrap" if parse_ver(v).first() == Some(&4) && lt(v, "4.3.1") => Some(("4.3.1".into(), "CVE-2019-8331 (XSS)")),
        "Lodash" if lt(v, "4.17.21") => Some(("4.17.21".into(), "CVE-2021-23337, CVE-2020-8203 (prototype pollution)")),
        "Moment" if lt(v, "2.29.4") => Some(("2.29.4".into(), "CVE-2022-31129, CVE-2022-24785")),
        "AngularJS" => Some(("Angular hiện đại (AngularJS 1.x đã hết hỗ trợ)".into(), "nhiều lỗ hổng XSS không còn được vá")),
        _ => None,
    }
}

fn lib_hit(where_: &str, l: &Lib, out: &mut Vec<Hit>) {
    if let Some((fixed, cve)) = lib_advisory(l) {
        out.push(
            Hit::new("WEB-JS-LIB-OLD", where_, None, format!("{} {}", l.name, l.version)).note(format!("{cve}; nâng lên {fixed}")),
        );
    }
}

pub fn libs_in_text(text: &str) -> Vec<Lib> {
    re!(JQ, r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)");
    re!(JQUI, r"jQuery UI - v(\d+\.\d+\.\d+)");
    re!(BS, r"Bootstrap v(\d+\.\d+\.\d+)");
    re!(LD, r#"(?s)lodash.{0,400}?VERSION\s*=\s*["'](\d+\.\d+\.\d+)["']|@license\s+Lodash\s+(\d+\.\d+\.\d+)"#);
    re!(MO, r"(?s)//! moment\.js.{0,40}?//! version : (\d+\.\d+\.\d+)");
    re!(NG, r"AngularJS v(1\.\d+\.\d+)");
    let head: &str = &text[..floor_char_boundary(text, 600_000)];
    let mut v = Vec::new();
    let mut add = |name, c: Option<regex::Captures>| {
        if let Some(c) = c {
            let ver = c.iter().skip(1).flatten().next().map(|m| m.as_str().to_string()).unwrap_or_default();
            if !ver.is_empty() {
                v.push(Lib { name, version: ver });
            }
        }
    };
    add("jQuery", JQ.captures(head));
    add("jQuery UI", JQUI.captures(head));
    add("Bootstrap", BS.captures(head));
    add("Lodash", LD.captures(head));
    add("Moment", MO.captures(head));
    add("AngularJS", NG.captures(head));
    v
}

fn floor_char_boundary(s: &str, i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    let mut j = i;
    while !s.is_char_boundary(j) {
        j -= 1;
    }
    j
}

/// Phiên bản đọc từ URL: CDN (`jquery@3.4.1`, `/jquery/3.4.1/`), tên file (`jquery-3.4.1.min.js`).
pub fn libs_in_url(u: &str) -> Vec<Lib> {
    re!(CDN, r"(?i)/(jquery-ui|jqueryui|jquery|bootstrap|lodash\.js|lodash|moment\.js|moment|angular\.js|angularjs)[@/](\d+\.\d+\.\d+)");
    re!(FILE, r"(?i)/(jquery-ui|jquery|bootstrap|lodash|moment|angular)[.\-](\d+\.\d+\.\d+)(?:\.min)?\.(?:js|css)");
    re!(WPQ, r"(?i)/(jquery-ui|jquery|bootstrap|lodash|moment)(?:\.min)?\.(?:js|css)\?ver=(\d+\.\d+\.\d+)");
    let mut v = Vec::new();
    for re in [&*CDN, &*FILE, &*WPQ] {
        if let Some(c) = re.captures(u) {
            let n = c[1].to_ascii_lowercase();
            let name = match n.as_str() {
                "jquery" => "jQuery",
                "jquery-ui" | "jqueryui" => "jQuery UI",
                "bootstrap" => "Bootstrap",
                "lodash" | "lodash.js" => "Lodash",
                "moment" | "moment.js" => "Moment",
                _ => "AngularJS",
            };
            if name == "AngularJS" && !c[2].starts_with("1.") {
                continue;
            }
            v.push(Lib { name, version: c[2].to_string() });
            break;
        }
    }
    v
}

pub fn lib_hits_from_url(page: &str, script: &Url, out: &mut Vec<Hit>) {
    for l in libs_in_url(script.as_str()) {
        if let Some((fixed, cve)) = lib_advisory(&l) {
            out.push(
                Hit::new("WEB-JS-LIB-OLD", page, None, format!("{} {} ({})", l.name, l.version, script))
                    .note(format!("{cve}; nâng lên {fixed}")),
            );
        }
    }
}

// ───────────────────────── Nền tảng cần vá ─────────────────────────

/// DEP-MUST-PATCH nhúng sẵn, áp cho phiên bản đoán được từ bên ngoài.
pub fn stack_hits(start: &str, stack: &Stack, out: &mut Vec<Hit>) {
    for (name, ver, ev) in &stack.items {
        let Some(v) = ver else { continue };
        match name.as_str() {
            "PHP" => {
                // PHP 8.1 hết hỗ trợ bảo mật 31/12/2025; 8.2 hết 31/12/2026.
                let pv = parse_ver(v);
                if pv.len() >= 2 && (pv[0] < 8 || pv[0] == 8 && pv[1] < 2) {
                    out.push(
                        Hit::new("WEB-STACK-VULNERABLE", start, None, format!("PHP {v} ({ev})"))
                            .note("phiên bản PHP đã hết hỗ trợ bảo mật; nâng lên PHP 8.3 trở lên")
                            .severity(Severity::High),
                    );
                }
            }
            "Next.js" => {
                let pv = parse_ver(v);
                let bad = (pv.first() == Some(&15) && lt(v, "15.5.18")) || (pv.first() == Some(&16) && lt(v, "16.2.6"));
                if bad {
                    out.push(
                        Hit::new("WEB-STACK-VULNERABLE", start, None, format!("Next.js {v} ({ev})"))
                            .note("CVE-2026-44575 vượt middleware; nâng lên 15.5.18 / 16.2.6")
                            .severity(Severity::Critical),
                    );
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkeys::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn headers() {
        let mut st = Stack::default();
        let mut out = vec![];
        let hs = vec![
            ("Set-Cookie".to_string(), "PHPSESSID=abc; path=/".to_string()),
            ("Set-Cookie".to_string(), "XSRF-TOKEN=abc; path=/".to_string()),
            ("X-Powered-By".to_string(), "PHP/7.4.3".to_string()),
        ];
        analyze_headers(&url("https://a.vn/"), &hs, true, &mut st, &mut out);
        let ids: Vec<_> = out.iter().map(|h| h.rule_id).collect();
        assert_eq!(ids, ["WEB-NO-HSTS", "WEB-HEADERS", "WEB-COOKIE-FLAGS", "WEB-VERSION-DISCLOSURE"]);
        stack_hits("https://a.vn/", &st, &mut out);
        assert_eq!(out.last().unwrap().rule_id, "WEB-STACK-VULNERABLE");
    }

    #[test]
    fn html_forms_and_mixed() {
        let html = r#"<html><head><meta name="generator" content="WordPress 6.1.1">
            <script src="http://cdn.x.com/a.js"></script>
            <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.4.1"></script></head>
            <body><form action="/login" method="get"><input type="password" name="p"></form>
            <form onsubmit="go()"><input type="password"></form>
            <a href="/about#x">a</a></body></html>"#;
        let mut st = Stack::default();
        let mut out = vec![];
        let info = analyze_html(&url("https://a.vn/"), html, true, &mut st, &mut out);
        let ids: Vec<_> = out.iter().map(|h| h.rule_id).collect();
        assert_eq!(ids, ["WEB-MIXED-CONTENT", "WEB-VERSION-DISCLOSURE", "WEB-LOGIN-FORM"]);
        assert!(st.has("WordPress"));
        assert_eq!(info.links[0].as_str(), "https://a.vn/about");
        assert_eq!(info.scripts.len(), 2);
    }

    #[test]
    fn js() {
        let js = format!(
            "const s=createClient('https://abcdefghijklmnopqrst.supabase.co','{}');s.from('profiles').select();\nconst k='{}';const p='{}';fetch('/api/orders');\n//# sourceMappingURL=main.js.map\n",
            fake_jwt("anon"),
            stripe_live_key(),
            stripe_publishable_key()
        );
        let mut st = Stack::default();
        let mut out = vec![];
        let info = analyze_js(&url("https://a.vn/static/main.js"), &js, &mut st, &mut out);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].rule_id, "WEB-JS-SECRET");
        assert!(!out[0].snippet.contains(&stripe_live_key()));
        assert_eq!(info.sourcemap.unwrap().as_str(), "https://a.vn/static/main.js.map");
        assert!(info.supabase_tables.contains("profiles"));
        assert_eq!(info.supabase_anon_keys.len(), 1);
        assert!(info.api_paths.contains("/api/orders"));
    }

    #[test]
    fn libs() {
        assert_eq!(libs_in_text("/*! jQuery v3.4.1 | (c) OpenJS */")[0].version, "3.4.1");
        assert_eq!(libs_in_url("https://cdn.jsdelivr.net/npm/bootstrap@4.1.3/dist/js/bootstrap.min.js")[0].name, "Bootstrap");
        assert_eq!(libs_in_url("https://a.vn/wp-includes/js/jquery/jquery.min.js?ver=3.4.1")[0].version, "3.4.1");
        assert!(lib_advisory(&Lib { name: "jQuery", version: "3.7.1".into() }).is_none());
        assert!(lib_advisory(&Lib { name: "Bootstrap", version: "4.6.2".into() }).is_none());
        assert!(lib_advisory(&Lib { name: "Bootstrap", version: "4.1.3".into() }).is_some());
        assert!(lib_advisory(&Lib { name: "Bootstrap", version: "5.3.0".into() }).is_none());
    }
}
