//! Django (nhóm A).

use super::{hit, re};
use crate::rules::util::{is_comment, user_input_near_in};
use crate::rules::FileCtx;
use crate::ruledb::Hit;
use crate::walk::SourceFile;

fn is_settings(rel: &str, content: &str) -> bool {
    (rel.ends_with("settings.py") || rel.contains("/settings/")) && (content.contains("INSTALLED_APPS") || content.contains("SECRET_KEY") || content.contains("DEBUG"))
}

/// File settings chỉ dành cho máy dev (dev.py, local.py, test.py…).
fn is_dev_settings(rel: &str) -> bool {
    let n = rel.rsplit('/').next().unwrap_or(rel);
    ["dev", "local", "test", "testing", "ci"].iter().any(|k| n.starts_with(k) || n.contains(&format!("_{k}")))
}

pub fn check(f: &SourceFile, fc: &FileCtx, out: &mut Vec<Hit>) {
    if f.ext() == "html" && (f.rel.contains("templates/") || f.content.contains("{% ")) {
        re!(TPL_SAFE, r"\{\{[^}]*\|\s*safe\b[^}]*\}\}|\{%\s*autoescape\s+off\s*%\}");
        for (i, l) in f.content.lines().enumerate() {
            if TPL_SAFE.is_match(l) {
                out.push(hit("DJ-MARK-SAFE", f, i, l).medium());
            }
        }
        return;
    }
    if f.ext() != "py" {
        return;
    }
    let lines: Vec<&str> = f.content.lines().collect();
    let sources = fc.input_sources();
    if is_settings(&f.rel, &f.content) {
        let dev = is_dev_settings(&f.rel);
        re!(DEBUG, r"^DEBUG\s*=\s*True\b");
        re!(SECRET, r#"^SECRET_KEY\s*=\s*['"]([^'"]{8,})['"]"#);
        re!(HOSTS, r#"^ALLOWED_HOSTS\s*=\s*\[[^\]]*['"]\*['"]"#);
        for (i, l) in lines.iter().enumerate() {
            if dev {
                continue;
            }
            if DEBUG.is_match(l) {
                out.push(hit("DJ-DEBUG-TRUE", f, i, l));
            }
            if let Some(c) = SECRET.captures(l) {
                out.push(Hit::new("DJ-SECRET-KEY", &f.rel, Some(i as u32 + 1), format!("SECRET_KEY = '{}'", crate::finding::mask_secret(&c[1]))));
            }
            if HOSTS.is_match(l) {
                out.push(hit("DJ-ALLOWED-HOSTS-ALL", f, i, l));
            }
        }
        re!(DRF_ANY, r#"['"]DEFAULT_PERMISSION_CLASSES['"]\s*:\s*\[?\s*\(?\s*['"]rest_framework\.permissions\.AllowAny['"]"#);
        for (i, l) in lines.iter().enumerate() {
            if DRF_ANY.is_match(l) {
                out.push(hit("DJ-DRF-ALLOWANY", f, i, l).note("mặc định toàn dự án là AllowAny"));
            }
        }
        return;
    }

    re!(RAW, r#"\.(?:raw|extra)\(\s*(?:f['"]|['"][^'"]*['"]\s*(?:%|\.format|\+))|cursor\.execute\(\s*(?:f['"]|['"][^'"]*['"]\s*(?:%\s*[^,(]|\.format|\+))|RawSQL\(\s*f['"]"#);
    re!(MARK_SAFE, r"\bmark_safe\(\s*(?:f['\x22]|[^'\x22)][^)]*)\)|SafeString\(");
    re!(CSRF_EXEMPT, r"^\s*@csrf_exempt\b");
    re!(ALLOW_ANY, r"permission_classes\s*=\s*\[?\(?\s*AllowAny|@permission_classes\(\s*\[\s*AllowAny");
    re!(WRITE_VIEW, r"(?i)class\s+\w+\((?:[^)]*)(?:ModelViewSet|CreateAPIView|UpdateAPIView|DestroyAPIView|ListCreateAPIView|RetrieveUpdateDestroyAPIView|GenericViewSet)|@api_view\(\s*\[[^\]]*['\x22](?:POST|PUT|PATCH|DELETE)");
    for (i, l) in lines.iter().enumerate() {
        if is_comment(l, &f.ext()) {
            continue;
        }
        if RAW.is_match(l) {
            let h = hit("DJ-RAW-SQL", f, i, l);
            out.push(if user_input_near_in(&lines, i, 10, &sources) { h } else { h.medium() });
        }
        if MARK_SAFE.is_match(l) && !l.contains("mark_safe(\"") && !l.contains("mark_safe('") {
            let h = hit("DJ-MARK-SAFE", f, i, l);
            out.push(if user_input_near_in(&lines, i, 10, &sources) { h } else { h.medium() });
        }
        if CSRF_EXEMPT.is_match(l) {
            let next: String = lines[i + 1..lines.len().min(i + 4)].join(" ").to_lowercase();
            if !next.contains("webhook") && !next.contains("callback") && !next.contains("ipn") {
                out.push(hit("DJ-CSRF-EXEMPT", f, i, l).medium());
            }
        }
        if ALLOW_ANY.is_match(l) {
            let win = lines[i.saturating_sub(8)..=i].join("\n");
            if WRITE_VIEW.is_match(&win) {
                out.push(hit("DJ-DRF-ALLOWANY", f, i, l).medium().note("view ghi dữ liệu mở cho mọi người"));
            }
        }
    }
}
