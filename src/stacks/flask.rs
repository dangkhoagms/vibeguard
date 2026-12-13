//! Flask (nhóm A).

use super::{hit, re};
use crate::rules::util::{is_comment, user_input_near_in};
use crate::rules::FileCtx;
use crate::ruledb::Hit;
use crate::walk::SourceFile;

pub fn check(f: &SourceFile, fc: &FileCtx, out: &mut Vec<Hit>) {
    if f.ext() != "py" {
        return;
    }
    let lines: Vec<&str> = f.content.lines().collect();
    let sources = fc.input_sources();
    re!(DEBUG, r"\.run\([^)]*debug\s*=\s*True|\bDEBUG\s*=\s*True\b|config\[\s*['\x22]DEBUG['\x22]\s*\]\s*=\s*True");
    re!(SSTI, r"render_template_string\(\s*(?:f['\x22]|[a-z_]\w*\s*[,)]|['\x22][^'\x22]*['\x22]\s*(?:%|\+|\.format))");
    re!(SECRET, r#"(?:secret_key|\[\s*['"]SECRET_KEY['"]\s*\])\s*=\s*['"]([^'"]*)['"]|SECRET_KEY\s*=\s*['"]([^'"]*)['"]"#);
    re!(SEND_FILE, r"send_file\(\s*(?:f['\x22]|['\x22][^'\x22]*['\x22]\s*\+|[^)'\x22]*(?:request\.|\+|os\.path\.join\([^)]*(?:request|filename|name|path)))");
    for (i, l) in lines.iter().enumerate() {
        if is_comment(l, &f.ext()) {
            continue;
        }
        if DEBUG.is_match(l) && !l.contains("os.environ") && !l.contains("getenv") {
            let under_main = lines[i.saturating_sub(3)..=i].iter().any(|x| x.contains("__main__"));
            let h = hit("FLASK-DEBUG", f, i, l);
            out.push(if under_main { h.medium().note("nằm trong if __name__ == '__main__' (chỉ khi chạy python app.py)") } else { h });
        }
        if SSTI.is_match(l) {
            let h = hit("FLASK-SSTI", f, i, l);
            out.push(if user_input_near_in(&lines, i, 10, &sources) { h } else { h.medium() });
        }
        if let Some(c) = SECRET.captures(l) {
            let v = c.get(1).or(c.get(2)).map(|m| m.as_str()).unwrap_or("");
            if !l.contains("environ") && !l.contains("getenv") {
                out.push(Hit::new("FLASK-SECRET-KEY", &f.rel, Some(i as u32 + 1), format!("SECRET_KEY = '{}'", crate::finding::mask_secret(v))));
            }
        }
        if SEND_FILE.is_match(l) && !l.contains("safe_join") && user_input_near_in(&lines, i, 6, &sources) {
            out.push(hit("FLASK-SEND-FILE", f, i, l));
        }
    }
}
