//! `vibeguard web <url>`: khám website từ bên ngoài (DESIGN.md mục 4.10).
//! Mức 1 chỉ tải những gì người truy cập bình thường thấy; mức 2 chỉ chạy với site đã xác minh.

pub mod analyze;
pub mod http;
pub mod robots;
pub mod tls;
pub mod verified;

use crate::config::Config;
use crate::i18n::{Lang, T};
use crate::report::ReportData;
use crate::ruledb::Hit;
use analyze::{JsInfo, Stack};
use anyhow::{Context, Result, bail};
use http::{Http, is_loopback_host};
use robots::Robots;
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::time::Duration;
use url::Url;

pub const RULE_IDS: &[&str] = &[
    "WEB-NO-HTTPS",
    "WEB-TLS-WEAK",
    "WEB-NO-HSTS",
    "WEB-HEADERS",
    "WEB-COOKIE-FLAGS",
    "WEB-MIXED-CONTENT",
    "WEB-JS-SECRET",
    "WEB-SOURCEMAP-PUBLIC",
    "WEB-STACK-VULNERABLE",
    "WEB-JS-LIB-OLD",
    "WEB-VERSION-DISCLOSURE",
    "WEB-LOGIN-FORM",
    "WEB-ERROR-LEAK",
    "WEB-API-HINT",
    "WEB-SECURITY-TXT",
    "WEBV-SENSITIVE-FILE",
    "WEBV-DIR-LISTING",
    "WEBV-WP-USERS",
    "WEBV-WP-XMLRPC",
    "WEBV-SUPABASE-RLS",
    "WEBV-FIREBASE-OPEN",
    "WEBV-CORS",
    "WEBV-DB-PORT",
];

/// Ngân sách mức 1 (mục 4.10).
pub const MAX_PAGES: usize = 50;
pub const MAX_ASSETS: usize = 100;
/// Vài request cố định ngoài trang và tài nguyên: robots.txt, security.txt, kiểm HTTP→HTTPS, chuyển hướng.
pub const FIXED_EXTRA: usize = 10;
pub const MAX_LEVEL2: usize = 100;
const PAGE_LIMIT: u64 = 2 * 1024 * 1024;
const ASSET_LIMIT: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct WebOptions {
    pub url: String,
    pub verified: bool,
    pub lang: Lang,
    pub max_pages: usize,
}

#[derive(Debug, Default)]
pub struct WebResult {
    pub start: Option<Url>,
    pub level: u8,
    pub hits: Vec<Hit>,
    pub pages: usize,
    pub assets: usize,
    pub requests: Vec<http::LogEntry>,
    pub stack: Stack,
    pub skipped: Vec<String>,
    pub notes: Vec<String>,
}

pub fn normalize_url(s: &str) -> Result<Url> {
    let s = s.trim();
    let with_scheme = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    let u = Url::parse(&with_scheme).with_context(|| format!("URL không hợp lệ: {s}"))?;
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        bail!("chỉ hỗ trợ URL http(s) có tên miền: {s}");
    }
    Ok(u)
}

/// Cùng site: cùng host, hoặc khác nhau đúng tiền tố `www.`; cùng cổng.
pub fn same_site(a: &Url, b: &Url) -> bool {
    let strip = |h: &str| h.trim_start_matches("www.").to_ascii_lowercase();
    match (a.host_str(), b.host_str()) {
        (Some(x), Some(y)) => strip(x) == strip(y) && a.port() == b.port(),
        _ => false,
    }
}

fn skip_link(u: &Url) -> bool {
    const EXT: &[&str] = &[
        ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".zip", ".rar", ".mp4", ".mp3", ".doc", ".docx",
        ".xls", ".xlsx", ".ppt", ".pptx", ".css", ".js", ".xml", ".json", ".ico", ".woff", ".woff2", ".avif",
    ];
    let p = u.path().to_ascii_lowercase();
    let q = u.query().unwrap_or("").to_ascii_lowercase();
    EXT.iter().any(|e| p.ends_with(e))
        || ["logout", "signout", "sign-out", "log-out", "delete", "remove", "unsubscribe", "add-to-cart", "add_to_cart"]
            .iter()
            .any(|w| p.contains(w) || q.contains(w))
        || p.contains("/wp-admin")
        || p.contains("/cart")
        || p.contains("/checkout")
        || q.contains("replytocom")
}

pub fn run(opts: &WebOptions) -> Result<WebResult> {
    let start = normalize_url(&opts.url)?;
    let host = start.host_str().unwrap_or("").to_string();
    let verified = opts.verified && crate::verify::is_verified(&start);
    if opts.verified && !verified {
        bail!(
            "site {host} chưa được xác minh (hoặc đã quá 24 giờ). Chạy `vibeguard verify {start}` rồi thử lại. Mức 2 không chạy khi chưa xác minh."
        );
    }
    let interval = if is_loopback_host(&host) { Duration::ZERO } else { Duration::from_millis(500) };
    let max_pages = opts.max_pages.min(MAX_PAGES);
    let mut http = Http::new(max_pages + MAX_ASSETS + FIXED_EXTRA, interval);
    let mut res = WebResult { start: Some(start.clone()), level: if verified { 2 } else { 1 }, ..Default::default() };

    // robots.txt
    let mut robots_url = start.clone();
    robots_url.set_path("/robots.txt");
    robots_url.set_query(None);
    let robots = match http.get(&robots_url, 512 * 1024, &[]) {
        Ok(r) if r.status == 200 && !r.is_html() => Robots::parse(&r.text()),
        _ => Robots::default(),
    };

    // Trang đầu, đi theo chuyển hướng trong cùng site
    let (first, chain) = http
        .get_follow(&start, PAGE_LIMIT, &|u| same_site(&start, u))
        .with_context(|| format!("không tải được {start}"))?;
    let base = first.url.clone();
    let site_https = base.scheme() == "https";
    if chain.len() > 1 {
        res.notes.push(format!("{} → {}", start, base));
    }

    // HTTPS
    if !site_https {
        let mut https = base.clone();
        let _ = https.set_scheme("https");
        let https_ok = !is_loopback_host(&host) && http.get(&https, 1024, &[]).is_ok_and(|r| r.status < 500);
        let msg = if https_ok { "site trả HTTP, không chuyển sang HTTPS dù HTTPS có chạy" } else { "site không chạy HTTPS" };
        res.hits.push(Hit::new("WEB-NO-HTTPS", base.as_str(), None, msg));
    } else {
        let mut plain = base.clone();
        let _ = plain.set_scheme("http");
        plain.set_path("/");
        plain.set_query(None);
        if let Ok(r) = http.get(&plain, 4096, &[]) {
            let to_https = r.is_redirect() && r.location().is_some_and(|l| l.scheme() == "https");
            if !to_https && r.status < 400 {
                res.hits.push(Hit::new("WEB-NO-HTTPS", plain.as_str(), None, format!("HTTP trả mã {} thay vì chuyển hướng sang HTTPS", r.status)));
            }
        }
        // TLS
        let port = base.port_or_known_default().unwrap_or(443);
        let thost = base.host_str().unwrap_or("").to_string();
        match tls::inspect(&thost, port) {
            Ok(info) => {
                if let Some(e) = &info.verify_error {
                    res.hits.push(Hit::new("WEB-TLS-WEAK", base.as_str(), None, format!("chứng chỉ không hợp lệ: {e}")));
                } else if let Some(d) = info.days_left
                    && d <= 14
                {
                    let until = info.not_after_unix.map(tls::ymd).unwrap_or_default();
                    res.hits.push(Hit::new("WEB-TLS-WEAK", base.as_str(), None, format!("chứng chỉ hết hạn ngày {until}, còn {d} ngày")));
                }
                if let (Some(d), Some(na)) = (info.days_left, info.not_after_unix) {
                    res.notes.push(format!("TLS: {} · chứng chỉ hết hạn {} (còn {d} ngày)", info.protocol.unwrap_or_default(), tls::ymd(na)));
                }
            }
            Err(e) => res.skipped.push(format!("kiểm chứng chỉ TLS: {e}")),
        }
        res.skipped.push("TLS 1.0/1.1: thư viện TLS của vibeguard không hỗ trợ giao thức cũ nên không thử được".into());
    }

    analyze::analyze_headers(&base, &first.headers, site_https, &mut res.stack, &mut res.hits);

    // Duyệt trang (BFS trong cùng site)
    let mut queue: VecDeque<(Url, Option<http::Resp>)> = VecDeque::new();
    queue.push_back((base.clone(), Some(first)));
    let mut seen_pages: HashSet<String> = HashSet::new();
    seen_pages.insert(base.as_str().to_string());
    for u in &chain {
        seen_pages.insert(u.as_str().to_string());
    }
    let mut scripts: Vec<Url> = Vec::new();
    let mut styles: Vec<Url> = Vec::new();
    let mut seen_assets: HashSet<String> = HashSet::new();
    let mut js = JsInfo::default();
    let mut robots_skipped = 0usize;
    let mut page_reqs = 1usize;
    let mut external_scripts: BTreeSet<String> = BTreeSet::new();

    while let Some((u, pre)) = queue.pop_front() {
        let resp = match pre {
            Some(r) => r,
            None => {
                if page_reqs >= max_pages {
                    res.skipped.push(format!("đã đủ {max_pages} trang: các trang còn lại không tải"));
                    break;
                }
                page_reqs += 1;
                match http.get(&u, PAGE_LIMIT, &[]) {
                    Ok(r) => r,
                    Err(_) => continue,
                }
            }
        };
        if !resp.is_html() {
            continue;
        }
        res.pages += 1;
        let html = resp.text();
        let mut page_hits = Vec::new();
        let info = analyze::analyze_html(&resp.url, &html, site_https, &mut res.stack, &mut page_hits);
        res.hits.extend(page_hits);
        for s in info.inline_scripts {
            js.merge(analyze::analyze_js(&resp.url, &s, &mut res.stack, &mut Vec::new()));
        }
        for s in info.scripts {
            analyze::lib_hits_from_url(resp.url.as_str(), &s, &mut res.hits);
            if same_site(&base, &s) {
                if seen_assets.insert(s.as_str().to_string()) {
                    scripts.push(s);
                }
            } else {
                external_scripts.insert(s.host_str().unwrap_or("").to_string());
            }
        }
        for s in info.styles {
            analyze::lib_hits_from_url(resp.url.as_str(), &s, &mut res.hits);
            if same_site(&base, &s) && seen_assets.insert(s.as_str().to_string()) {
                styles.push(s);
            }
        }
        for l in info.links {
            if !same_site(&base, &l) || skip_link(&l) {
                continue;
            }
            let mut l = l;
            if l.scheme() != base.scheme() {
                let _ = l.set_scheme(base.scheme());
            }
            if !seen_pages.insert(l.as_str().to_string()) {
                continue;
            }
            if !robots.allowed(l.path()) {
                robots_skipped += 1;
                continue;
            }
            if seen_pages.len() <= max_pages * 4 {
                queue.push_back((l, None));
            }
        }
    }
    if robots_skipped > 0 {
        res.skipped.push(format!("{robots_skipped} trang bị robots.txt chặn nên không tải"));
    }

    // Tài nguyên JS rồi CSS, trong ngân sách
    let mut maps_checked = 0;
    for a in scripts.iter().chain(styles.iter()) {
        if res.assets >= MAX_ASSETS || http.remaining() <= 3 {
            res.skipped.push("hết ngân sách tài nguyên: một số file JS/CSS chưa tải".into());
            break;
        }
        if !robots.allowed(a.path()) {
            continue;
        }
        let Ok(r) = http.get(a, ASSET_LIMIT, &[]) else { continue };
        if r.status != 200 {
            continue;
        }
        res.assets += 1;
        let text = r.text();
        let mut hits = Vec::new();
        let info = analyze::analyze_js(a, &text, &mut res.stack, &mut hits);
        res.hits.extend(hits);
        // Chỉ kiểm file .map mà chính bundle tham chiếu.
        if let Some(m) = info.sourcemap.clone()
            && same_site(&base, &m)
            && maps_checked < 5
            && http.remaining() > 3
        {
            maps_checked += 1;
            if let Ok(mr) = http.get(&m, 512, &[]) {
                let head = mr.text();
                if mr.status == 200 && head.trim_start().starts_with('{') && (head.contains("\"sources\"") || head.contains("\"mappings\"") || head.contains("\"version\"")) {
                    res.hits.push(Hit::new("WEB-SOURCEMAP-PUBLIC", m.as_str(), None, format!("{a} → {m}")));
                }
            }
        }
        js.merge(info);
    }

    // security.txt
    let mut sec = base.clone();
    sec.set_path("/.well-known/security.txt");
    sec.set_query(None);
    let has_sec = http.get(&sec, 8192, &[]).is_ok_and(|r| r.status == 200 && !r.is_html() && r.text().to_ascii_lowercase().contains("contact:"));
    if !has_sec {
        res.hits.push(Hit::new("WEB-SECURITY-TXT", sec.as_str(), None, "không có"));
    } else {
        res.notes.push(format!("Có security.txt: {sec}"));
    }

    // Gợi ý API (chỉ liệt kê, không gọi thử)
    let mut hints: Vec<String> = Vec::new();
    hints.extend(js.supabase_urls.iter().map(|u| format!("Supabase {u}")));
    hints.extend(js.firebase_db_urls.iter().map(|u| format!("Firebase RTDB {u}")));
    hints.extend(js.firebase_projects.iter().map(|p| format!("Firebase project {p}")));
    hints.extend(js.api_paths.iter().take(20).cloned());
    if !hints.is_empty() {
        let mut h = Hit::new("WEB-API-HINT", base.as_str(), None, hints.join(", "));
        if !js.supabase_urls.is_empty() || !js.firebase_projects.is_empty() || res.stack.has("WordPress") {
            h = h.note("cần chủ site xác minh để kiểm tiếp ở mức 2 (RLS / Security Rules / WordPress)");
        }
        res.hits.push(h);
    }
    if !external_scripts.is_empty() {
        res.notes.push(format!("Script từ domain khác (không tải): {}", external_scripts.into_iter().take(15).collect::<Vec<_>>().join(", ")));
    }

    analyze::stack_hits(base.as_str(), &res.stack, &mut res.hits);
    res.skipped.push("tra OSV / kho lỗ hổng WordPress theo phiên bản: chưa có ở bản dựng này (chỉ dùng danh sách phải vá nhúng sẵn)".into());

    // Mức 2
    if verified {
        let mut h2 = Http::new(MAX_LEVEL2, if is_loopback_host(&host) { Duration::ZERO } else { Duration::from_secs(1) });
        let stack = res.stack.clone();
        verified::run(&base, &stack, &js, &mut h2, &mut res);
        res.requests.extend(h2.log);
    }

    res.requests.splice(0..0, http.log);
    Ok(res)
}

pub fn to_report(res: WebResult, cfg: &Config, lang: Lang) -> ReportData {
    let target = res.start.as_ref().map(|u| u.to_string()).unwrap_or_default();
    let scan = crate::scan::finalize(merge_repeats(res.hits), cfg, lang, 0);
    let title = if res.level == 2 { T::web_title_l2(lang) } else { T::web_title_l1(lang) };
    let mut r = ReportData::new("web", format!("{} — {}", T::report_title(lang), title), target, scan.findings, false);
    r.overview.push((T::web_stack(lang).into(), res.stack.describe()));
    r.overview.push((T::web_pages(lang).into(), res.pages.to_string()));
    r.overview.push((T::web_assets(lang).into(), res.assets.to_string()));
    r.overview.push((T::web_requests(lang).into(), res.requests.len().to_string()));
    for n in &res.notes {
        r.overview.push(("•".into(), n.clone()));
    }
    r.notes.push(T::web_no_score(lang).to_string());
    r.notes.push(format!("{}: {}.", T::web_not_checked(lang), T::web_not_checked_list(lang)));
    r.notes.push(format!("{}: {}", T::web_next(lang), if res.level == 2 { T::web_next_l2(lang) } else { T::web_next_l1(lang) }));
    for s in &res.skipped {
        r.coverage.push((T::web_skipped(lang).into(), s.clone()));
    }
    if !scan.ignored.is_empty() {
        r.coverage.push((T::ignored_by_config(lang).into(), scan.ignored.len().to_string()));
    }
    r
}

/// Gộp lỗi giống hệt nhau xuất hiện trên nhiều trang (cùng luật, cùng bằng chứng) thành một dòng.
pub fn merge_repeats(hits: Vec<Hit>) -> Vec<Hit> {
    let mut out: Vec<Hit> = Vec::new();
    let mut counts: Vec<usize> = Vec::new();
    for h in hits {
        if let Some(i) = out.iter().position(|o| o.rule_id == h.rule_id && o.snippet == h.snippet && o.line.is_none() && h.line.is_none()) {
            counts[i] += 1;
            continue;
        }
        out.push(h);
        counts.push(0);
    }
    for (h, n) in out.iter_mut().zip(counts) {
        if n > 0 {
            let extra = format!("lặp lại ở {n} trang khác");
            h.note = Some(match h.note.take() {
                Some(x) => format!("{x}; {extra}"),
                None => extra,
            });
        }
    }
    out
}
