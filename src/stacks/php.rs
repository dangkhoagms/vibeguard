//! PHP thuần (nhóm A).

use super::{hit, re};
use crate::rules::util::is_comment;
use crate::rules::FileCtx;
use crate::ruledb::Hit;
use crate::walk::SourceFile;

pub fn check(f: &SourceFile, _fc: &FileCtx, out: &mut Vec<Hit>) {
    let ext = f.ext();
    if f.name() == "php.ini" || f.name() == ".user.ini" || f.name() == ".htaccess" {
        re!(DISPLAY, r"(?i)^\s*(?:php_flag\s+|php_value\s+)?display_errors\s*=?\s*(?:on|1|true)\b");
        for (i, l) in f.content.lines().enumerate() {
            if DISPLAY.is_match(l) {
                out.push(hit("PHP-DISPLAY-ERRORS", f, i, l));
            }
        }
        return;
    }
    if ext != "php" {
        return;
    }
    let lines: Vec<&str> = f.content.lines().collect();
    re!(SQL_CALL, r#"(?:mysqli_query|mysql_query|->query|->exec|->multi_query|pg_query|sqlsrv_query)\s*\("#);
    re!(SQL_INTERP, r#""[^"]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)[^"]*(?:\$_(?:GET|POST|REQUEST|COOKIE)|\{?\$\w+)|'\s*\.\s*\$_(?:GET|POST|REQUEST|COOKIE)|(?i:select|insert|update|delete|where)[^;]*'\s*\.\s*\$\w+"#);
    re!(SQL_BUILD, r#"^\s*\$(\w+)\s*=\s*["'][^;]*(?i:select|insert\s+into|update\s+\w+\s+set|delete\s+from|where)[^;]*(?:\$_(?:GET|POST|REQUEST|COOKIE)|["']\s*\.\s*\$\w+|"[^"]*\$\w+)"#);
    re!(INCLUDE, r"\b(?:include|include_once|require|require_once)\s*\(?\s*[^;]*\$_(?:GET|POST|REQUEST|COOKIE)");
    re!(INI_DISPLAY, r#"ini_set\(\s*['"]display_errors['"]\s*,\s*['"]?(?:1|on|true)['"]?\s*\)|error_reporting\(\s*E_ALL\s*\)\s*;\s*ini_set\(\s*['"]display_errors"#);
    re!(WEAK_PW, r#"(?i)(?:md5|sha1|crypt)\s*\(\s*\$(?:_POST\[\s*['"]\w*pass|\w*pass)"#);
    re!(UPLOAD, r"move_uploaded_file\s*\(");
    re!(UPLOAD_CHECK, r"(?i)pathinfo\([^)]*PATHINFO_EXTENSION|mime_content_type|finfo_file|getimagesize|in_array\(\s*\$\w*ext|exif_imagetype|\$_FILES\[[^\]]+\]\['type'\]");
    re!(LOGIN_OK, r#"\$_SESSION\[\s*['"](?:user|user_id|uid|logged_in|login|username|admin|auth)['"]\s*\]\s*="#);

    let mut built_sql: Vec<(String, usize)> = Vec::new();
    let mut login_line: Option<usize> = None;
    for (i, l) in lines.iter().enumerate() {
        if is_comment(l, &f.ext()) {
            continue;
        }
        if let Some(c) = SQL_BUILD.captures(l) {
            built_sql.push((c[1].to_string(), i));
        }
        if SQL_CALL.is_match(l) {
            if SQL_INTERP.is_match(l) {
                out.push(hit("PHP-SQLI-MYSQLI", f, i, l));
            } else if let Some((_, bi)) = built_sql.iter().find(|(v, _)| l.contains(&format!("${v})")) || l.contains(&format!("${v},"))) {
                // Báo ở dòng ghép chuỗi (nơi cần sửa), ghi chú dòng gọi.
                out.push(hit("PHP-SQLI-MYSQLI", f, *bi, lines[*bi]).note(format!("chạy ở dòng {}", i + 1)));
            }
        }
        if INCLUDE.is_match(l) {
            out.push(hit("PHP-INCLUDE-INPUT", f, i, l));
        }
        if INI_DISPLAY.is_match(l) {
            out.push(hit("PHP-DISPLAY-ERRORS", f, i, l));
        }
        if WEAK_PW.is_match(l) {
            out.push(hit("PHP-WEAK-PASSWORD", f, i, l));
        }
        if UPLOAD.is_match(l) {
            let win = lines[i.saturating_sub(15)..=i].join("\n");
            if !UPLOAD_CHECK.is_match(&win) {
                out.push(hit("PHP-UPLOAD-NOCHECK", f, i, l));
            } else if win.contains("['type']") && !win.contains("finfo") && !win.contains("PATHINFO_EXTENSION") && !win.contains("getimagesize") {
                out.push(hit("PHP-UPLOAD-NOCHECK", f, i, l).medium().note("chỉ kiểm $_FILES[...]['type'] do trình duyệt gửi, giả được"));
            }
        }
        if login_line.is_none() && LOGIN_OK.is_match(l) {
            login_line = Some(i);
        }
    }
    if let Some(i) = login_line
        && (f.content.contains("password_verify") || f.content.contains("$_POST"))
        && !f.content.contains("session_regenerate_id")
    {
        out.push(hit("PHP-SESSION-FIXATION", f, i, lines[i]).medium());
    }
}
