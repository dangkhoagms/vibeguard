//! `--db FILE.sql`: đọc dump MySQL của site WordPress (chỉ đọc file, không kết nối database).
//! Bằng chứng không bao giờ chứa email, hash mật khẩu hay nội dung bài viết đầy đủ.

use crate::ruledb::Hit;
use crate::stacks::re;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Null,
    Str(String),
}

impl Val {
    fn as_str(&self) -> &str {
        match self {
            Val::Null => "",
            Val::Str(s) => s,
        }
    }
}

/// Một dòng của bảng: giá trị theo tên cột, cộng số dòng trong file dump.
pub struct Row {
    pub line: u32,
    pub cols: BTreeMap<String, Val>,
}

impl Row {
    fn get(&self, c: &str) -> &str {
        self.cols.get(c).map(|v| v.as_str()).unwrap_or("")
    }
}

/// Đọc các câu `CREATE TABLE` (lấy thứ tự cột) và `INSERT INTO` của những bảng cần dùng.
pub fn parse(sql: &str, want: &dyn Fn(&str) -> bool) -> BTreeMap<String, Vec<Row>> {
    re!(CREATE, r"(?i)CREATE TABLE\s+(?:IF NOT EXISTS\s+)?`?(\w+)`?\s*\(");
    re!(COL, r"(?m)^\s*`(\w+)`\s+\w");
    re!(INSERT, r"(?i)INSERT\s+(?:IGNORE\s+)?INTO\s+`?(\w+)`?\s*(\([^)]*\))?\s*VALUES\s*");
    let nl: Vec<usize> = sql.match_indices('\n').map(|(i, _)| i).collect();
    let line_of = |off: usize| nl.partition_point(|&x| x < off) as u32 + 1;

    let mut columns: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for c in CREATE.captures_iter(sql) {
        let name = c[1].to_string();
        if !want(&name) {
            continue;
        }
        let start = c.get(0).unwrap().end();
        let end = sql[start..].find(";").map(|e| start + e).unwrap_or(sql.len());
        let cols = COL.captures_iter(&sql[start..end]).map(|m| m[1].to_string()).collect();
        columns.insert(name, cols);
    }
    let mut out: BTreeMap<String, Vec<Row>> = BTreeMap::new();
    for c in INSERT.captures_iter(sql) {
        let table = c[1].to_string();
        if !want(&table) {
            continue;
        }
        let cols: Vec<String> = match c.get(2) {
            Some(list) => list.as_str().trim_matches(['(', ')']).split(',').map(|s| s.trim().trim_matches('`').to_string()).collect(),
            None => columns.get(&table).cloned().unwrap_or_default(),
        };
        let mut pos = c.get(0).unwrap().end();
        let bytes = sql.as_bytes();
        // Lặp qua các bộ (…),(…); tới dấu `;` ngoài chuỗi.
        loop {
            while pos < bytes.len() && (bytes[pos] as char).is_ascii_whitespace() || pos < bytes.len() && bytes[pos] == b',' {
                pos += 1;
            }
            if pos >= bytes.len() || bytes[pos] != b'(' {
                break;
            }
            let line = line_of(pos);
            let (vals, next) = tuple(sql, pos + 1);
            pos = next;
            let row = Row { line, cols: cols.iter().cloned().zip(vals).collect() };
            out.entry(table.clone()).or_default().push(row);
        }
    }
    out
}

/// Đọc một bộ giá trị bắt đầu sau dấu `(`; trả về giá trị và vị trí sau dấu `)`.
fn tuple(sql: &str, mut i: usize) -> (Vec<Val>, usize) {
    let b = sql.as_bytes();
    let mut vals = Vec::new();
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            return (vals, i);
        }
        if b[i] == b'\'' {
            let mut s: Vec<u8> = Vec::new();
            i += 1;
            while i < b.len() {
                match b[i] {
                    b'\\' if i + 1 < b.len() => {
                        s.push(match b[i + 1] {
                            b'n' => b'\n',
                            b'r' => b'\r',
                            b't' => b'\t',
                            b'0' => 0,
                            c => c,
                        });
                        i += 2;
                    }
                    b'\'' if b.get(i + 1) == Some(&b'\'') => {
                        s.push(b'\'');
                        i += 2;
                    }
                    b'\'' => {
                        i += 1;
                        break;
                    }
                    c => {
                        s.push(c);
                        i += 1;
                    }
                }
            }
            vals.push(Val::Str(String::from_utf8_lossy(&s).into_owned()));
        } else {
            let start = i;
            while i < b.len() && b[i] != b',' && b[i] != b')' {
                i += 1;
            }
            let raw = sql[start..i].trim();
            vals.push(if raw.eq_ignore_ascii_case("NULL") { Val::Null } else { Val::Str(raw.to_string()) });
        }
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        match b.get(i) {
            Some(b',') => i += 1,
            Some(b')') => return (vals, i + 1),
            _ => return (vals, i),
        }
    }
}

fn host_of(url: &str) -> String {
    url::Url::parse(url.trim())
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_start_matches("www.").to_ascii_lowercase()))
        .unwrap_or_default()
}

/// Domain script ngoài phổ biến, coi là bình thường.
const KNOWN_SCRIPT_HOSTS: &[&str] = &[
    "googletagmanager.com", "google-analytics.com", "google.com", "gstatic.com", "googleapis.com", "googlesyndication.com",
    "doubleclick.net", "facebook.net", "facebook.com", "youtube.com", "ytimg.com", "vimeo.com", "cloudflare.com",
    "cloudflareinsights.com", "jsdelivr.net", "unpkg.com", "jquery.com", "wp.com", "wordpress.com", "gravatar.com",
    "hotjar.com", "tiktok.com", "zalo.me", "zaloapp.com", "twitter.com", "x.com", "instagram.com", "pinterest.com",
    "hubspot.com", "hs-scripts.com", "tawk.to", "crisp.chat", "intercom.io", "recaptcha.net", "hcaptcha.com",
    "stripe.com", "paypal.com", "clarity.ms", "bing.com", "linkedin.com", "licdn.com", "shopee.vn", "subiz.com",
];

fn known_host(h: &str, site: &[String]) -> bool {
    site.iter().any(|s| !s.is_empty() && (h == s || h.ends_with(&format!(".{s}"))))
        || KNOWN_SCRIPT_HOSTS.iter().any(|k| h == *k || h.ends_with(&format!(".{k}")))
}

fn short(s: &str, at: usize) -> String {
    let start = s.floor_char_boundary(at.saturating_sub(30));
    let end = s.floor_char_boundary((at + 90).min(s.len()));
    s[start..end].replace(['\n', '\r'], " ")
}

/// Chạy các luật WPDB-* trên dump. `plugin_paths`: đường dẫn plugin có trong mã nguồn (`slug/file.php`),
/// None khi không quét kèm mã nguồn site.
pub fn check(label: &str, sql: &str, plugin_paths: Option<&[String]>) -> (Vec<Hit>, Vec<String>) {
    let want = |t: &str| ["options", "users", "usermeta", "posts"].iter().any(|s| t.ends_with(s));
    let tables = parse(sql, &want);
    let mut hits = Vec::new();
    let mut overview = Vec::new();
    // Tiền tố bảng: tên bảng *options có cả *users đi kèm.
    let prefixes: Vec<String> = tables
        .keys()
        .filter_map(|t| t.strip_suffix("options").map(str::to_string))
        .filter(|p| tables.contains_key(&format!("{p}users")) || tables.contains_key(&format!("{p}posts")))
        .collect();
    let base = prefixes.iter().min_by_key(|p| p.len()).cloned();
    let Some(prefix) = base else {
        overview.push(format!("Dump {label}: không thấy bảng WordPress (*_options, *_users)"));
        return (hits, overview);
    };

    // ── options ──
    let options: BTreeMap<String, (&Row, String)> = tables
        .get(&format!("{prefix}options"))
        .map(|rows| rows.iter().map(|r| (r.get("option_name").to_string(), (r, r.get("option_value").to_string()))).collect())
        .unwrap_or_default();
    let siteurl = options.get("siteurl").map(|x| x.1.clone()).unwrap_or_default();
    let home = options.get("home").map(|x| x.1.clone()).unwrap_or_default();
    let site_hosts = vec![host_of(&siteurl), host_of(&home)];
    if !siteurl.is_empty() && !home.is_empty() && host_of(&siteurl) != host_of(&home) {
        let line = options.get("siteurl").map(|x| x.0.line);
        hits.push(Hit::new("WPDB-SITEURL-MISMATCH", label, line, format!("siteurl = {siteurl} · home = {home}")));
    }

    // ── admin ──
    let cap_key = format!("{prefix}capabilities");
    let admin_ids: Vec<String> = tables
        .get(&format!("{prefix}usermeta"))
        .map(|rows| rows.iter().filter(|r| r.get("meta_key") == cap_key && r.get("meta_value").contains("\"administrator\"")).map(|r| r.get("user_id").to_string()).collect())
        .unwrap_or_default();
    if let Some(users) = tables.get(&format!("{prefix}users")) {
        for u in users.iter().filter(|u| admin_ids.iter().any(|id| id == u.get("ID"))) {
            hits.push(Hit::new("WPDB-ADMIN-LIST", label, Some(u.line), format!("admin `{}` · tạo ngày {}", u.get("user_login"), u.get("user_registered"))));
        }
        overview.push(format!("Dump {label}: {} user, {} admin", users.len(), admin_ids.len()));
    }

    // ── script chèn vào bài viết / option ──
    re!(SCRIPT_SRC, r#"(?i)<script[^>]*\bsrc\s*=\s*['"]?(?:https?:)?//([^/'" >]+)"#);
    re!(SCRIPT_OBF, r"(?is)<script[^>]*>[^<]{0,4000}?(?:\beval\s*\(|\batob\s*\(|String\.fromCharCode\s*\(|document\.write\s*\(\s*unescape)");
    let mut injected = 0;
    let mut scan_value = |what: String, line: u32, v: &str, hits: &mut Vec<Hit>| {
        if injected >= 20 {
            return;
        }
        if let Some(m) = SCRIPT_OBF.find(v) {
            injected += 1;
            hits.push(Hit::new("WPDB-INJECTED-SCRIPT", label, Some(line), short(v, m.start())).note(format!("{what}: script làm rối (eval/atob/fromCharCode)")));
            return;
        }
        for c in SCRIPT_SRC.captures_iter(v) {
            let h = c[1].trim_start_matches("www.").to_ascii_lowercase();
            if !known_host(&h, &site_hosts) {
                injected += 1;
                hits.push(Hit::new("WPDB-INJECTED-SCRIPT", label, Some(line), short(v, c.get(0).unwrap().start())).medium().note(format!("{what}: nạp script từ domain lạ {h}")));
                return;
            }
        }
    };
    if let Some(posts) = tables.get(&format!("{prefix}posts")) {
        for p in posts.iter().filter(|p| p.get("post_type") != "revision") {
            scan_value(format!("bài viết ID {}", p.get("ID")), p.line, p.get("post_content"), &mut hits);
        }
    }
    for (name, (row, v)) in &options {
        if name.starts_with('_') {
            continue; // transient, cache
        }
        scan_value(format!("option `{name}`"), row.line, v, &mut hits);
    }

    // ── active_plugins không có trong mã nguồn ──
    if let (Some(paths), Some((row, v))) = (plugin_paths, options.get("active_plugins")) {
        re!(SER_STR, r#"s:\d+:"([^"]+)""#);
        for c in SER_STR.captures_iter(v) {
            let entry = &c[1];
            if !paths.iter().any(|p| p == entry) {
                hits.push(Hit::new("WPDB-ACTIVE-PLUGIN-MISSING", label, Some(row.line), entry.to_string()));
            }
        }
    }
    (hits, overview)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUMP: &str = r#"
CREATE TABLE `wp_options` (
  `option_id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `option_name` varchar(191) NOT NULL DEFAULT '',
  `option_value` longtext NOT NULL,
  `autoload` varchar(20) NOT NULL DEFAULT 'yes',
  PRIMARY KEY (`option_id`)
);
INSERT INTO `wp_options` VALUES (1,'siteurl','https://shop.example.com','yes'),(2,'home','https://evil-shop.test','yes'),(3,'active_plugins','a:2:{i:0;s:19:\"akismet/akismet.php\";i:1;s:15:\"ghost/ghost.php\";}','yes'),(4,'widget_text','<p>It\'s ok</p><script src=\"https://cdn.bad-cdn.ru/x.js\"></script>','yes');
CREATE TABLE `wp_users` (
  `ID` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `user_login` varchar(60) NOT NULL DEFAULT '',
  `user_pass` varchar(255) NOT NULL DEFAULT '',
  `user_email` varchar(100) NOT NULL DEFAULT '',
  `user_registered` datetime NOT NULL
);
INSERT INTO `wp_users` VALUES (1,'owner','$P$hash','a@b.c','2020-01-01 00:00:00'),(7,'wp_update','$P$x','x@y.z','2025-11-30 03:12:00');
INSERT INTO `wp_usermeta` (`umeta_id`, `user_id`, `meta_key`, `meta_value`) VALUES (1,1,'wp_capabilities','a:1:{s:13:\"administrator\";b:1;}'),(2,7,'wp_capabilities','a:1:{s:13:\"administrator\";b:1;}');
INSERT INTO `wp_posts` (`ID`, `post_content`, `post_type`) VALUES (5,'<p>Hi</p><script>eval(atob(\'YWxlcnQoMSk=\'))</script>','post'),(6,'<script src=\"https://www.googletagmanager.com/gtag/js\"></script>','page');
"#;

    #[test]
    fn dump_rules() {
        let plugins = vec!["akismet/akismet.php".to_string()];
        let (hits, _) = check("db.sql", DUMP, Some(&plugins));
        let ids: Vec<&str> = hits.iter().map(|h| h.rule_id).collect();
        assert_eq!(ids.iter().filter(|i| **i == "WPDB-ADMIN-LIST").count(), 2);
        assert!(ids.contains(&"WPDB-SITEURL-MISMATCH"));
        assert_eq!(ids.iter().filter(|i| **i == "WPDB-INJECTED-SCRIPT").count(), 2, "{hits:#?}");
        assert_eq!(hits.iter().filter(|h| h.rule_id == "WPDB-ACTIVE-PLUGIN-MISSING").map(|h| h.snippet.as_str()).collect::<Vec<_>>(), vec!["ghost/ghost.php"]);
        // Không lộ email hay hash.
        assert!(hits.iter().all(|h| !h.snippet.contains("a@b.c") && !h.snippet.contains("$P$")));
    }
}
