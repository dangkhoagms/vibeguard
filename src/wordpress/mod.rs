//! WordPress (DESIGN.md mục 4.4): luật code plugin/theme, cấu hình site, đường dẫn nguy hiểm.
//! Toàn vẹn (checksum) ở `integrity`, mã độc ở `malware`, dump database ở `dbdump`.

pub mod dbdump;
pub mod integrity;
pub mod malware;

use crate::detect::{Project, Stack};
use crate::rules::util::is_comment;
use crate::rules::{FileCtx, ProjectCtx};
use crate::ruledb::Hit;
use crate::stacks::{hit, re};
use crate::walk::SourceFile;
use std::collections::BTreeMap;

pub const RULE_IDS: &[&str] = &[
    "WP-SQLI-NO-PREPARE",
    "WP-AJAX-NOPRIV-WRITE",
    "WP-REST-OPEN",
    "WP-NO-CAP-CHECK",
    "WP-NO-NONCE",
    "WP-XSS-UNESCAPED",
    "WP-UNSAFE-UPLOAD",
    "WP-UNSERIALIZE-INPUT",
    "WP-EXTRACT-INPUT",
    "WP-FILE-INCLUDE",
    "WP-CONFIG-COMMITTED",
    "WP-DEBUG-ON",
    "WP-DEBUG-LOG-PUBLIC",
    "WP-FILE-EDIT-ON",
    "WP-BACKUP-IN-WEBROOT",
    "WP-DEFAULT-SALTS",
    "WP-CORE-MODIFIED",
    "WP-CORE-UNKNOWN-FILE",
    "WP-PLUGIN-MODIFIED",
    "WP-PHP-IN-UPLOADS",
    "MAL-OBFUSCATED-EVAL",
    "MAL-WEBSHELL-SIG",
    "WPDB-ADMIN-LIST",
    "WPDB-SITEURL-MISMATCH",
    "WPDB-INJECTED-SCRIPT",
    "WPDB-ACTIVE-PLUGIN-MISSING",
];

/// File lõi WordPress (tính từ gốc site): không phải code của người dùng.
pub fn is_core_path(local: &str) -> bool {
    local.starts_with("wp-admin/")
        || local.starts_with("wp-includes/")
        || (!local.contains('/') && (local.starts_with("wp-") && local.ends_with(".php") && local != "wp-config.php" || local == "index.php" || local == "xmlrpc.php"))
}

/// Dự án là một site WordPress đầy đủ (không chỉ plugin/theme rời).
pub fn is_site(p: &Project, paths: &[String]) -> bool {
    p.has(Stack::WordPress) && ["wp-config.php", "wp-includes/version.php", "wp-config-sample.php", "wp-login.php"].iter().any(|f| paths.iter().any(|x| x == &join(&p.root, f)))
}

pub fn join(a: &str, b: &str) -> String {
    if a.is_empty() { b.to_string() } else { format!("{a}/{b}") }
}

pub fn is_php(ext: &str) -> bool {
    matches!(ext, "php" | "phtml" | "inc" | "php5" | "php7" | "phar" | "pht")
}

// Nguồn input người dùng của PHP/WordPress.
re!(SUPERGLOBAL, r"\$_(?:GET|POST|REQUEST|COOKIE)\b");
re!(NONCE, r"check_ajax_referer|check_admin_referer|wp_verify_nonce");
re!(CAP, r"current_user_can\s*\(|user_can\s*\(|is_super_admin\s*\(");
re!(WP_WRITE, r"\$wpdb->(?:insert|update|delete|replace|query)\s*\(|\b(?:update_option|add_option|delete_option|update_site_option|wp_insert_\w+|wp_update_\w+|wp_delete_\w+|wp_trash_post|update_post_meta|add_post_meta|delete_post_meta|update_user_meta|add_user_meta|delete_user_meta|wp_set_password|wp_create_user|wp_set_current_user|wp_set_auth_cookie|set_role|add_role|remove_role|update_term_meta|wp_set_object_terms|move_uploaded_file|file_put_contents|unlink)\s*\(|->set_role\s*\(");
// Ghi "yếu": chỉ thêm bản ghi mới (form liên hệ, đăng ký nhận tin…), có thể là chủ đích của form công khai.
re!(WP_WEAK_WRITE, r"\$wpdb->insert\s*\(|\bwp_insert_(?:post|comment)\s*\(|\badd_post_meta\s*\(");

pub fn check(f: &SourceFile, fc: &FileCtx, out: &mut Vec<Hit>) {
    let local = fc.local(&f.rel);
    let ext = f.ext();
    if local == "wp-config.php" {
        check_config(f, out);
        return;
    }
    if !is_php(&ext) || is_core_path(local) {
        return;
    }
    let lines: Vec<&str> = f.content.lines().collect();
    re!(SQL_CALL, r"\$wpdb->(?:query|get_results|get_var|get_row|get_col)\s*\(\s*(.*)");
    re!(ECHO, r"\becho\b|\bprint\b|<\?=|\bprintf\s*\(");
    re!(XSS_SRC, r#"\$_(?:GET|POST|REQUEST|COOKIE)\b|\$_SERVER\[\s*['"](?:REQUEST_URI|PHP_SELF|QUERY_STRING|HTTP_REFERER|HTTP_USER_AGENT)['"]"#);
    re!(XSS_SRC_DB, r"\bget_option\s*\(|\bget_post_meta\s*\(|\bget_user_meta\s*\(|\bget_query_var\s*\(|\bget_term_meta\s*\(");
    re!(ESCAPED, r"esc_html|esc_attr|esc_url|esc_js|esc_textarea|wp_kses|absint\s*\(|intval\s*\(|\(int\)|number_format|sanitize_\w+\s*\(|wp_json_encode|json_encode|count\s*\(|isset\s*\(|empty\s*\(");
    re!(UNSERIALIZE, r"\b(?:maybe_)?unserialize\s*\(");
    re!(EXTRACT, r"\bextract\s*\(\s*\$_(?:POST|GET|REQUEST)");
    re!(INCLUDE, r"\b(?:include|include_once|require|require_once)\b[^;]*\$_(?:GET|POST|REQUEST|COOKIE)");
    re!(UPLOAD, r"\bmove_uploaded_file\s*\(");
    re!(UPLOAD_CHECK, r"wp_check_filetype(?:_and_ext)?\s*\(|finfo_file|mime_content_type|getimagesize|exif_imagetype");

    for (i, l) in lines.iter().enumerate() {
        if is_comment(l, &ext) {
            continue;
        }
        // WP-SQLI-NO-PREPARE
        if let Some(c) = SQL_CALL.captures(l) {
            if let Some((conf_high, note)) = sql_risk(&c[1], &lines, i) {
                let h = hit("WP-SQLI-NO-PREPARE", f, i, l);
                let h = if conf_high { h } else { h.medium() };
                out.push(match note {
                    Some(n) => h.note(n),
                    None => h,
                });
            }
        }
        // WP-XSS-UNESCAPED
        if ECHO.is_match(l) && !ESCAPED.is_match(l) {
            if XSS_SRC.is_match(l) {
                out.push(hit("WP-XSS-UNESCAPED", f, i, l));
            } else if XSS_SRC_DB.is_match(l) {
                out.push(hit("WP-XSS-UNESCAPED", f, i, l).medium().note("in giá trị từ database (option/meta) không escape"));
            }
        }
        if UNSERIALIZE.is_match(l) {
            if SUPERGLOBAL.is_match(l) {
                out.push(hit("WP-UNSERIALIZE-INPUT", f, i, l));
            } else if lines[i.saturating_sub(5)..i].iter().any(|x| SUPERGLOBAL.is_match(x)) {
                out.push(hit("WP-UNSERIALIZE-INPUT", f, i, l).medium());
            }
        }
        if EXTRACT.is_match(l) {
            out.push(hit("WP-EXTRACT-INPUT", f, i, l));
        }
        if INCLUDE.is_match(l) {
            out.push(hit("WP-FILE-INCLUDE", f, i, l));
        }
        if UPLOAD.is_match(l) {
            let win = lines[i.saturating_sub(20)..=i].join("\n");
            let h = hit("WP-UNSAFE-UPLOAD", f, i, l);
            out.push(if UPLOAD_CHECK.is_match(&win) { h.medium().note("có kiểm loại file nhưng vẫn tự lưu bằng move_uploaded_file thay cho wp_handle_upload") } else { h });
        }
    }

    // WP-REST-OPEN
    re!(REST, r"register_rest_route\s*\(");
    for m in REST.find_iter(&f.content) {
        let call = balanced(&f.content, m.end() - 1, '(', ')').unwrap_or(&f.content[m.start()..f.content.len().min(m.start() + 2000)]);
        if !rest_is_write(call) {
            continue;
        }
        let line_idx = f.content[..m.start()].matches('\n').count();
        re!(PERM_TRUE, r#"['"]permission_callback['"]\s*=>\s*(?:['"]__return_true['"]|(?:static\s+)?function\s*\([^)]*\)\s*(?::\s*bool\s*)?\{\s*return\s+true\s*;\s*\}|fn\s*\([^)]*\)\s*=>\s*true)"#);
        if !call.contains("permission_callback") {
            out.push(hit("WP-REST-OPEN", f, line_idx, lines.get(line_idx).unwrap_or(&"")).note("route ghi dữ liệu không khai permission_callback"));
        } else if PERM_TRUE.is_match(call) {
            out.push(hit("WP-REST-OPEN", f, line_idx, lines.get(line_idx).unwrap_or(&"")).note("permission_callback luôn trả true"));
        }
    }
}

/// Đoạn văn bản từ `open_at` (vị trí ký tự mở) tới ký tự đóng tương ứng, bỏ qua chuỗi trong nháy.
pub fn balanced(s: &str, open_at: usize, open: char, close: char) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.get(open_at) != Some(&(open as u8)) {
        return None;
    }
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = open_at;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'\'' || b == b'"' {
                    quote = Some(b);
                } else if b == open as u8 {
                    depth += 1;
                } else if b == close as u8 {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&s[open_at..=i]);
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn rest_is_write(call: &str) -> bool {
    re!(METHODS, r#"(?i)['"]methods['"]\s*=>\s*([^\n]*)"#);
    match METHODS.captures(call) {
        None => false, // mặc định GET
        Some(c) => {
            let v = c[1].to_ascii_uppercase();
            ["POST", "PUT", "PATCH", "DELETE", "CREATABLE", "EDITABLE", "DELETABLE", "ALLMETHODS"].iter().any(|m| v.contains(m))
        }
    }
}

/// Bỏ các phần an toàn khỏi biểu thức SQL: tên bảng của $wpdb, biến tên bảng.
fn strip_safe(s: &str) -> String {
    re!(SAFE, r"\{?\$wpdb->\w+\}?|\{?\$(?:table|table_name|tbl|\w*_table)\}?\b");
    SAFE.replace_all(s, "").into_owned()
}

/// Có biến bị ghép vào chuỗi SQL không.
fn has_interp(s: &str) -> bool {
    re!(VAR, r"\$[A-Za-z_]\w*");
    VAR.is_match(&strip_safe(s))
}

/// Trả Some((tin cậy cao?, ghi chú)) nếu lời gọi $wpdb có nguy cơ SQL injection.
fn sql_risk(arg: &str, lines: &[&str], i: usize) -> Option<(bool, Option<String>)> {
    let arg = arg.trim_start();
    if arg.starts_with("$wpdb->prepare") {
        return None;
    }
    re!(SANITIZED, r"absint\s*\(|intval\s*\(|\(int\)|esc_sql\s*\(|sanitize_key\s*\(|\(float\)");
    re!(ONLY_VAR, r"^\$(\w+)\s*[,)]");
    let input_near = |stmt: &str| SUPERGLOBAL.is_match(stmt) || lines[i.saturating_sub(10)..=i].iter().any(|x| SUPERGLOBAL.is_match(x));
    if let Some(c) = ONLY_VAR.captures(arg) {
        let var = &c[1];
        // Phép gán gần nhất của biến (kể cả .=) trong 40 dòng trước.
        let assign = Regex::new(&format!(r"^\s*\${}\s*(\.?=)\s*(.*)", regex::escape(var))).unwrap();
        let mut parts: Vec<&str> = Vec::new();
        for l in lines[i.saturating_sub(40)..i].iter().rev() {
            if let Some(a) = assign.captures(l) {
                parts.push(a.get(2).map(|m| m.as_str()).unwrap_or(""));
                if a.get(1).map(|m| m.as_str()) == Some("=") {
                    break;
                }
            }
        }
        if parts.is_empty() || parts.iter().any(|p| p.trim_start().starts_with("$wpdb->prepare")) {
            return None;
        }
        let joined = parts.join(" ");
        if !has_interp(&joined) {
            return None;
        }
        let sanitized = SANITIZED.is_match(&joined);
        return Some((!sanitized && input_near(&joined), Some(format!("câu SQL ghép trong biến ${var}"))));
    }
    if !has_interp(arg) {
        return None;
    }
    let sanitized = SANITIZED.is_match(arg);
    Some((!sanitized && input_near(arg), None))
}

use regex::Regex;

fn check_config(f: &SourceFile, out: &mut Vec<Hit>) {
    re!(DEBUG_TRUE, r#"define\s*\(\s*['"]WP_DEBUG['"]\s*,\s*true"#);
    re!(DISPLAY_OFF, r#"define\s*\(\s*['"]WP_DEBUG_DISPLAY['"]\s*,\s*false"#);
    re!(FILE_EDIT, r#"define\s*\(\s*['"]DISALLOW_FILE_(?:EDIT|MODS)['"]\s*,\s*true"#);
    let lines: Vec<&str> = f.content.lines().collect();
    if !DISPLAY_OFF.is_match(&f.content)
        && let Some((i, l)) = lines.iter().enumerate().find(|(_, l)| DEBUG_TRUE.is_match(l) && !l.trim_start().starts_with("//"))
    {
        out.push(hit("WP-DEBUG-ON", f, i, l));
    }
    if !FILE_EDIT.is_match(&f.content) {
        out.push(Hit::new("WP-FILE-EDIT-ON", &f.rel, None, "DISALLOW_FILE_EDIT chưa đặt"));
    }
    let salts = lines.iter().enumerate().filter(|(_, l)| l.contains("put your unique phrase here")).count();
    if let Some((i, l)) = lines.iter().enumerate().find(|(_, l)| l.contains("put your unique phrase here")) {
        out.push(hit("WP-DEFAULT-SALTS", f, i, l).note(format!("{salts} khoá/salt còn giá trị mặc định")));
    }
}

// ───────────────────────── cấp dự án: hook AJAX/admin-post ─────────────────────────

struct Handler<'a> {
    hook: String,
    nopriv: bool,
    file: &'a SourceFile,
    line: usize,
    body: &'a str,
}

/// Tìm thân hàm `function name(` trong các file.
fn find_function<'a>(files: &[&'a SourceFile], name: &str) -> Option<(&'a SourceFile, usize, &'a str)> {
    let re = Regex::new(&format!(r"\bfunction\s+&?{}\s*\(", regex::escape(name))).ok()?;
    for f in files {
        if let Some(m) = re.find(&f.content) {
            let brace = f.content[m.end()..].find('{')? + m.end();
            let body = balanced(&f.content, brace, '{', '}')?;
            let line = f.content[..m.start()].matches('\n').count();
            return Some((f, line, body));
        }
    }
    None
}

pub fn check_project(files: &[SourceFile], ctx: &ProjectCtx, out: &mut Vec<Hit>) {
    re!(HOOK, r#"add_action\s*\(\s*['"]((?:wp_ajax_nopriv_|wp_ajax_|admin_post_nopriv_|admin_post_)[\w-]+)['"]\s*,\s*"#);
    re!(CALLBACK, r#"^(?:['"]([\w\\]+)['"]|(?:array\s*\(|\[)\s*(?:\$this|self::class|static::class|__CLASS__|[\w\\]+::class|['"][\w\\]+['"]|\$\w+)\s*,\s*['"](\w+)['"]\s*(?:\)|\]))"#);
    re!(CLOSURE, r"^(?:static\s+)?function\s*\(");
    for p in ctx.projects.iter().filter(|p| p.has(Stack::WordPress)) {
        let mine: Vec<&SourceFile> = files
            .iter()
            .filter(|f| is_php(&f.ext()) && p.contains(&f.rel) && !is_core_path(p.local(&f.rel)) && crate::detect::project_for(&ctx.projects, &f.rel).is_some_and(|q| q.root == p.root))
            .collect();
        let mut handlers: Vec<Handler> = Vec::new();
        for f in &mine {
            for c in HOOK.captures_iter(&f.content) {
                let hook = c[1].to_string();
                let nopriv = hook.contains("_nopriv_");
                let rest = &f.content[c.get(0).unwrap().end()..];
                if let Some(cb) = CALLBACK.captures(rest) {
                    let name = cb.get(1).or(cb.get(2)).map(|m| m.as_str().rsplit('\\').next().unwrap_or("")).unwrap_or("");
                    if let Some((hf, line, body)) = find_function(&mine, name) {
                        handlers.push(Handler { hook, nopriv, file: hf, line, body });
                    }
                } else if CLOSURE.is_match(rest) {
                    let start = c.get(0).unwrap().end();
                    if let Some(b) = f.content[start..].find('{')
                        && let Some(body) = balanced(&f.content, start + b, '{', '}')
                    {
                        let line = f.content[..start].matches('\n').count();
                        handlers.push(Handler { hook, nopriv, file: f, line, body });
                    }
                }
            }
        }
        // Một hàm có thể gắn cả wp_ajax_ và wp_ajax_nopriv_: gom theo (file, dòng).
        let mut by_fn: BTreeMap<(String, usize), Vec<&Handler>> = BTreeMap::new();
        for h in &handlers {
            by_fn.entry((h.file.rel.clone(), h.line)).or_default().push(h);
        }
        for hs in by_fn.values() {
            let h = hs[0];
            let line_text = h.file.content.lines().nth(h.line).unwrap_or("");
            let writes = WP_WRITE.is_match(h.body);
            if !writes {
                continue;
            }
            let hooks: Vec<&str> = hs.iter().map(|x| x.hook.as_str()).collect();
            let any_nopriv = hs.iter().any(|x| x.nopriv);
            let has_cap = CAP.is_match(h.body);
            if any_nopriv && !has_cap {
                let strong = WP_WRITE.find_iter(h.body).any(|m| !WP_WEAK_WRITE.is_match(m.as_str()));
                let hit = Hit::new("WP-AJAX-NOPRIV-WRITE", &h.file.rel, Some(h.line as u32 + 1), crate::rules::util::snippet(line_text)).note(format!("hook: {}", hooks.join(", ")));
                out.push(if strong { hit } else { hit.medium().note(format!("hook: {}; chỉ thêm bản ghi mới (có thể là form công khai có chủ đích)", hooks.join(", "))) });
            }
            if !any_nopriv && !has_cap {
                out.push(
                    Hit::new("WP-NO-CAP-CHECK", &h.file.rel, Some(h.line as u32 + 1), crate::rules::util::snippet(line_text))
                        .medium()
                        .note(format!("hook: {} (mọi user đã đăng nhập, kể cả subscriber, gọi được)", hooks.join(", "))),
                );
            }
            if !any_nopriv && !NONCE.is_match(h.body) && SUPERGLOBAL.is_match(h.body) {
                out.push(Hit::new("WP-NO-NONCE", &h.file.rel, Some(h.line as u32 + 1), crate::rules::util::snippet(line_text)).note(format!("hook: {}", hooks.join(", "))));
            }
        }
        // File xử lý $_POST rồi ghi dữ liệu, không có nonce, không thuộc handler nào ở trên (trang admin tự xử lý form).
        for f in &mine {
            if handlers.iter().any(|h| h.file.rel == f.rel) || NONCE.is_match(&f.content) || !WP_WRITE.is_match(&f.content) {
                continue;
            }
            re!(POST_READ, r"\$_POST\s*\[|\$_REQUEST\s*\[");
            if let Some((i, l)) = f.content.lines().enumerate().find(|(_, l)| POST_READ.is_match(l)) {
                out.push(hit("WP-NO-NONCE", f, i, l).medium().note("file đọc $_POST và ghi dữ liệu nhưng không kiểm nonce ở đâu"));
            }
        }
    }
}

/// Luật theo đường dẫn (kể cả file nhị phân không đọc được nội dung): PHP trong uploads, backup, debug.log.
pub fn check_paths(paths: &[String], files: &[SourceFile], ctx: &ProjectCtx, out: &mut Vec<Hit>) {
    re!(BACKUP, r"(?i)\.(?:sql|sql\.gz|sql\.zip|zip|tar|tar\.gz|tgz|gz|bz2|7z|rar|bak|old|orig|save|swp|wpress)$|wp-config\.php[~.].*$");
    re!(UPLOAD_PHP, r"(?i)\.(?:php\d?|phtml|phar|pht|phps)$");
    let content: BTreeMap<&str, &str> = files.iter().map(|f| (f.rel.as_str(), f.content.as_str())).collect();
    for p in ctx.projects.iter().filter(|p| is_site(p, paths)) {
        let mut backups: Vec<&String> = Vec::new();
        for path in paths.iter().filter(|x| p.contains(x)) {
            let local = p.local(path);
            if local.starts_with("wp-content/uploads/") && UPLOAD_PHP.is_match(local) {
                let silent = content.get(path.as_str()).is_some_and(|c| c.len() < 200 && c.to_lowercase().contains("silence is golden"));
                if !silent {
                    out.push(Hit::new("WP-PHP-IN-UPLOADS", path, None, local.to_string()));
                }
            }
            if local == "wp-content/debug.log" || local.starts_with("wp-content/") && local.ends_with("/debug.log") {
                out.push(Hit::new("WP-DEBUG-LOG-PUBLIC", path, None, local.to_string()));
            }
            if BACKUP.is_match(local) && !local.starts_with("wp-content/plugins/") && !local.starts_with("wp-content/themes/") && !is_core_path(local) {
                backups.push(path);
            }
        }
        for b in backups.iter().take(20) {
            out.push(Hit::new("WP-BACKUP-IN-WEBROOT", b, None, p.local(b).to_string()));
        }
        if backups.len() > 20 {
            out.push(Hit::new("WP-BACKUP-IN-WEBROOT", &p.root, None, format!("… và {} file khác", backups.len() - 20)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_risk_cases() {
        let l = vec!["$id = $_GET['id'];", "$wpdb->get_row(\"SELECT * FROM {$wpdb->posts} WHERE ID = $id\");"];
        assert!(sql_risk("\"SELECT * FROM {$wpdb->posts} WHERE ID = $id\");", &l, 1).is_some_and(|r| r.0));
        assert!(sql_risk("$wpdb->prepare(\"SELECT ... %d\", $id));", &l, 1).is_none());
        assert!(sql_risk("\"SELECT * FROM {$wpdb->posts} LIMIT 5\");", &l, 1).is_none());
        let l2 = vec!["$sql = $wpdb->prepare('SELECT %d', $id);", "$wpdb->query($sql);"];
        assert!(sql_risk("$sql);", &l2, 1).is_none());
        let l3 = vec!["$sql = \"DELETE FROM $table WHERE id = \" . $_POST['id'];", "$wpdb->query($sql);"];
        assert!(sql_risk("$sql);", &l3, 1).is_some_and(|r| r.0));
        let l4 = vec!["$sql = \"DELETE FROM x WHERE id = \" . absint($id);", "$wpdb->query($sql);"];
        assert!(sql_risk("$sql);", &l4, 1).is_some_and(|r| !r.0));
    }

    #[test]
    fn rest_methods() {
        assert!(rest_is_write("( 'x/v1', '/a', array( 'methods' => 'POST', 'callback' => 'f' ) )"));
        assert!(rest_is_write("( 'x/v1', '/a', [ 'methods' => WP_REST_Server::CREATABLE ] )"));
        assert!(!rest_is_write("( 'x/v1', '/a', [ 'callback' => 'f' ] )"));
    }
}
