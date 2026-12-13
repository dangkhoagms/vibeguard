//! 4.1 Lộ key / secret, và SUPA-SERVICE-ROLE-CLIENT (đọc payload JWT).

use super::FileCtx;
use super::util::{entropy, is_client_file, is_generated, is_placeholder, snippet};
use crate::finding::mask_secret;
use crate::ruledb::Hit;
use crate::walk::SourceFile;
use base64::Engine;
use regex::Regex;
use std::sync::LazyLock;

/// Một mẫu key của nhà cung cấp.
struct Provider {
    name: &'static str,
    re: Regex,
    /// Key loại này hay được công khai có chủ đích (Google AIza dùng cho Maps/Firebase): đặt Medium.
    medium: bool,
}

static PROVIDERS: LazyLock<Vec<Provider>> = LazyLock::new(|| {
    let p = |name, re: &str, medium| Provider { name, re: Regex::new(re).unwrap(), medium };
    vec![
        p("Anthropic", r"\bsk-ant-[A-Za-z0-9_\-]{32,}", false),
        p("OpenAI", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}", false),
        p("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", false),
        p("Stripe secret", r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}", false),
        p("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", false),
        p("GitHub token", r"\bgithub_pat_[A-Za-z0-9_]{50,}", false),
        p("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", true),
        p("Slack token", r"\bxox[abposr]-[0-9A-Za-z\-]{10,}", false),
        p("Slack webhook", r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+", false),
        p("SendGrid", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b", false),
        p("Twilio API key", r"\bSK[0-9a-f]{32}\b", true),
        p("Telegram bot token", r"\b\d{8,10}:AA[0-9A-Za-z_\-]{33}\b", false),
        p("AWS secret key", r#"(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b"#, false),
    ]
});

static PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----").unwrap()
});
static JWT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}").unwrap());

/// Một secret tìm thấy trong một dòng văn bản; dùng chung cho `scan` và `web` (WEB-JS-SECRET).
#[derive(Debug, Clone)]
pub struct KeyMatch {
    pub kind: &'static str,
    pub value: String,
    /// true: loại key hay được công khai có chủ đích, cần người xem lại.
    pub medium: bool,
}

/// Tìm key nhà cung cấp, private key và JWT service_role trong một dòng.
/// Không trả về key được phép công khai: anon key Supabase, `pk_live_` Stripe.
pub fn find_keys(line: &str) -> Vec<KeyMatch> {
    let mut out: Vec<KeyMatch> = Vec::new();
    for p in PROVIDERS.iter() {
        for c in p.re.captures_iter(line) {
            let m = c.get(1).unwrap_or_else(|| c.get(0).unwrap());
            let v = m.as_str();
            if is_placeholder(v) || v == "AKIAIOSFODNN7EXAMPLE" {
                continue;
            }
            // sk-ant-… cũng khớp mẫu OpenAI: bỏ trùng.
            if out.iter().any(|k| k.value.contains(v) || v.contains(&k.value)) {
                continue;
            }
            out.push(KeyMatch { kind: p.name, value: v.to_string(), medium: p.medium });
        }
    }
    if let Some(m) = PRIVATE_KEY.find(line)
        && has_key_body(&line[m.end()..])
    {
        out.push(KeyMatch { kind: "private key", value: "-----BEGIN PRIVATE KEY-----".into(), medium: false });
    }
    for m in JWT.find_iter(line) {
        if jwt_role(m.as_str()).as_deref() == Some("service_role") {
            out.push(KeyMatch { kind: "Supabase service_role", value: m.as_str().to_string(), medium: false });
        }
    }
    out
}

static KEY_BODY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:\\n|\\r|\s)*(?:Proc-Type:|[A-Za-z0-9+/]{40,})").unwrap());

/// Sau header `-----BEGIN … PRIVATE KEY-----` có thân key thật (base64), không chỉ là chuỗi header trong code.
pub fn has_key_body(after_header: &str) -> bool {
    KEY_BODY.is_match(after_header)
}

/// Đọc trường `role` trong payload JWT (không kiểm chữ ký: chỉ để phân loại).
pub fn jwt_role(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v.get("role")?.as_str().map(str::to_string)
}

static PUBLIC_ENV: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b((?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]+)").unwrap());
static PUBLIC_ENV_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*(?:export\s+)?((?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]+)\s*=\s*["']?([^"'\s#]*)"#)
        .unwrap()
});
static HARDCODED_PW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:password|passwd|pwd|db_pass(?:word)?|mysql_password|postgres_password)\b["']?\s*(?:=>|[:=])\s*["']([^"'\s]{4,})["']"#)
        .unwrap()
});
static CONN_STRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|mssql)://[^:@\s/"']+:([^@\s"'/]+)@"#).unwrap()
});
static ENTROPY_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b([A-Za-z0-9_.\-]*(?:key|token|secret)[A-Za-z0-9_\-]*)["']?\s*(?:=>|[:=])\s*["']([A-Za-z0-9+/_\-=]{20,})["']"#)
        .unwrap()
});

/// Tên biến công khai mà nhìn giống secret.
fn secret_like_name(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    if ["PUBLISHABLE", "ANON", "PUBLIC_KEY", "SITE_KEY", "SITEKEY", "MEASUREMENT", "PROJECT_ID", "APP_ID", "URL"]
        .iter()
        .any(|ok| n.contains(ok))
    {
        return false;
    }
    [
        "SECRET",
        "SERVICE_ROLE",
        "SERVICE_KEY",
        "PRIVATE",
        "PASSWORD",
        "PASSWD",
        "DATABASE_URL",
        "DB_URL",
        "OPENAI",
        "ANTHROPIC",
        "STRIPE_SK",
        "_SK_",
        "ADMIN_KEY",
        "MASTER_KEY",
    ]
    .iter()
    .any(|s| n.contains(s))
}

fn secret_like_value(v: &str) -> bool {
    !is_placeholder(v)
        && (v.starts_with("sk_live_")
            || v.starts_with("sk-")
            || v.starts_with("rk_live_")
            || (v.starts_with("eyJ") && jwt_role(v).as_deref() == Some("service_role"))
            || !find_keys(v).iter().all(|k| k.medium))
}

pub fn check(f: &SourceFile, ctx: &FileCtx, out: &mut Vec<Hit>) {
    if is_generated(f) {
        return;
    }
    let ext = f.ext();
    let is_env = f.is_env_file() || f.name().to_ascii_lowercase().starts_with(".env");
    let client = is_client_file(f, ctx.is_vite());
    let is_test = f.rel.contains("test") || f.rel.contains("spec") || f.rel.contains("fixture");
    let is_i18n = ["locales/", "locale/", "i18n/", "lang/", "translations/"].iter().any(|d| f.rel.contains(d));
    let lines: Vec<&str> = f.content.lines().collect();
    let firebase_cfg = f.content.contains("authDomain") || f.content.contains("firebase");

    for (i, line) in lines.iter().enumerate() {
        let ln = Some(i as u32 + 1);
        let mut flagged_values: Vec<String> = Vec::new();

        // SECRET-PUBLIC-ENV (khai báo trong .env)
        let mut public_env_line = false;
        if is_env && let Some(c) = PUBLIC_ENV_ASSIGN.captures(line) {
            let (name, value) = (&c[1], &c[2]);
            if !value.is_empty() && (secret_like_name(name) && !is_placeholder(value) || secret_like_value(value)) {
                public_env_line = true;
                out.push(Hit::new("SECRET-PUBLIC-ENV", &f.rel, ln, mask_line(line, value)).note(name.to_string()));
                flagged_values.push(value.to_string());
            }
        }
        // SECRET-PUBLIC-ENV (dùng trong code: process.env.NEXT_PUBLIC_SECRET…)
        if !is_env && super::util::is_js(&ext) {
            for c in PUBLIC_ENV.captures_iter(line) {
                let name = &c[1];
                if secret_like_name(name) && (line.contains("env.") || line.contains("env[")) {
                    out.push(Hit::new("SECRET-PUBLIC-ENV", &f.rel, ln, snippet(line)).note(name.to_string()));
                }
            }
        }

        // Private key nhiều dòng: header một dòng, thân base64 ở dòng sau.
        if let Some(m) = PRIVATE_KEY.find(line)
            && !has_key_body(&line[m.end()..])
            && lines.get(i + 1).is_some_and(|n| has_key_body(n))
        {
            out.push(Hit::new("SECRET-PRIVATE-KEY", &f.rel, ln, "-----BEGIN … PRIVATE KEY-----"));
        }

        // Key nhà cung cấp, private key, JWT service_role
        for k in find_keys(line) {
            if flagged_values.iter().any(|v| v.contains(&k.value)) {
                continue;
            }
            let masked = mask_line(line, &k.value);
            if k.kind == "Supabase service_role" {
                let in_public_var = PUBLIC_ENV.is_match(line);
                if client || in_public_var {
                    out.push(Hit::new("SUPA-SERVICE-ROLE-CLIENT", &f.rel, ln, masked));
                } else if !is_env {
                    out.push(Hit::new("SECRET-PROVIDER-KEY", &f.rel, ln, masked).note(k.kind));
                }
                // Trong .env phía server: đúng chỗ; SECRET-ENV-COMMITTED lo phần commit.
                continue;
            }
            if is_env && !public_env_line {
                // Key trong .env là đúng chỗ, trừ khi file bị commit (luật riêng).
                continue;
            }
            if k.kind == "private key" {
                out.push(Hit::new("SECRET-PRIVATE-KEY", &f.rel, ln, "-----BEGIN … PRIVATE KEY-----"));
                continue;
            }
            // Cấu hình web Firebase (apiKey AIza…) được phép công khai.
            if k.kind == "Google API key" && firebase_cfg {
                continue;
            }
            let hit = Hit::new("SECRET-PROVIDER-KEY", &f.rel, ln, masked).note(k.kind);
            out.push(if k.medium || is_test { hit.medium() } else { hit });
            flagged_values.push(k.value);
        }

        // SUPA-SERVICE-ROLE-CLIENT: tham chiếu biến service role trong code client
        if client && !is_env && line.to_ascii_uppercase().contains("SERVICE_ROLE") && line.contains("env") {
            out.push(Hit::new("SUPA-SERVICE-ROLE-CLIENT", &f.rel, ln, snippet(line)).medium());
        }

        if is_env {
            continue;
        }

        // SECRET-HARDCODED-PASSWORD
        if f.name() != "wp-config.php" && !is_i18n {
            if let Some(c) = CONN_STRING.captures(line) {
                let pw = &c[1];
                // `$VAR`, `%s`, `{}` / `{pw}` là chỗ chèn giá trị lúc chạy, không phải mật khẩu.
                let interpolated = pw.starts_with('$') || pw.starts_with('%') || pw.starts_with('{');
                if !is_placeholder(pw) && !interpolated && pw != "password" {
                    out.push(Hit::new("SECRET-HARDCODED-PASSWORD", &f.rel, ln, mask_line(line, pw)));
                    flagged_values.push(pw.to_string());
                }
            } else if let Some(c) = HARDCODED_PW.captures(line) {
                let pw = &c[1];
                let lower = pw.to_ascii_lowercase();
                let label = ["password", "passwd", "mật_khẩu", "pass", "pwd", "secret", "true", "false", "null", "none"];
                let looks_like_label = label.contains(&lower.as_str()) || pw.contains(' ');
                let looks_like_ref = pw.starts_with('$') || pw.starts_with('%') || pw.starts_with(':') || pw.contains("env");
                if !is_placeholder(pw) && !looks_like_label && !looks_like_ref && !is_test {
                    out.push(Hit::new("SECRET-HARDCODED-PASSWORD", &f.rel, ln, mask_line(line, pw)).medium());
                    flagged_values.push(pw.to_string());
                }
            }
        }

        // SECRET-HIGH-ENTROPY
        for c in ENTROPY_ASSIGN.captures_iter(line) {
            let (name, v) = (&c[1], &c[2]);
            let nl = name.to_ascii_lowercase();
            if flagged_values.iter().any(|f| f.contains(v) || v.contains(f.as_str())) {
                continue;
            }
            if ["public", "publishable", "anon", "site_key", "sitekey", "cache", "storage_key", "storagekey", "keyword", "monkey", "turkey", "hotkey", "keyboard", "tokenizer"]
                .iter()
                .any(|s| nl.contains(s))
            {
                continue;
            }
            if v.starts_with("AIza") && firebase_cfg {
                continue;
            }
            if v.starts_with("eyJ") && jwt_role(v).is_some_and(|r| r != "service_role") {
                continue;
            }
            if is_placeholder(v) || v.starts_with("pk_") || v.chars().all(|c| c.is_ascii_hexdigit()) && v.len() == 40 && name.contains("sha") {
                continue;
            }
            if entropy(v) >= 4.0 && v.chars().any(|c| c.is_ascii_digit()) && v.chars().any(|c| c.is_ascii_alphabetic()) {
                out.push(Hit::new("SECRET-HIGH-ENTROPY", &f.rel, ln, mask_line(line, v)).medium());
            }
        }
    }
}

/// Dòng bằng chứng với giá trị bí mật đã che.
pub fn mask_line(line: &str, secret: &str) -> String {
    if secret.is_empty() {
        return snippet(line);
    }
    snippet(&line.replace(secret, &mask_secret(secret)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkeys::*;

    fn run(rel: &str, content: &str) -> Vec<Hit> {
        let mut out = Vec::new();
        check(&SourceFile::new(rel, content), &FileCtx::none(), &mut out);
        out
    }

    #[test]
    fn provider_keys() {
        let h = run("server/ai.ts", &format!("const k = \"{}\";", openai_key()));
        assert_eq!(h.len(), 1, "{h:?}");
        assert_eq!(h[0].rule_id, "SECRET-PROVIDER-KEY");
        assert!(!h[0].snippet.contains(&openai_key()));
        let h = run("server/ai.ts", &format!("const k = \"{}\";", anthropic_key()));
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].note.as_deref(), Some("Anthropic"));
    }

    #[test]
    fn anon_key_is_fine_service_role_is_not() {
        let anon = fake_jwt("anon");
        assert!(run("src/lib/supabase.ts", &format!("createClient(url, \"{anon}\")")).is_empty());
        let sr = fake_jwt("service_role");
        let h = run("components/Admin.tsx", &format!("createClient(url, \"{sr}\")"));
        assert_eq!(h[0].rule_id, "SUPA-SERVICE-ROLE-CLIENT");
    }

    #[test]
    fn public_env() {
        let h = run(".env.local", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=abc123def456ghi789\nNEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOi\n");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].rule_id, "SECRET-PUBLIC-ENV");
    }

    #[test]
    fn passwords() {
        let h = run("db.js", &format!("const url = 'postgres://admin:{}@db.host:5432/app';", "S3cretPass"));
        assert_eq!(h[0].rule_id, "SECRET-HARDCODED-PASSWORD");
        assert!(run("db.js", "const url = `postgres://admin:${process.env.PW}@db/app`;").is_empty());
        assert!(run("db.rs", "let url = format!(\"postgres://admin:{}@db/app\", pw);").is_empty());
        assert!(run("db.py", "url = f\"postgres://admin:{pw}@db/app\"").is_empty());
        assert!(run("form.tsx", "<input type=\"password\" placeholder=\"Password\" />").is_empty());
        assert!(run("i18n.ts", "password: 'Mật khẩu'").is_empty());
    }

    #[test]
    fn private_key() {
        let pem = crate::testkeys::private_key_pem();
        let h = run("deploy/key.pem", &pem);
        assert_eq!(h.len(), 1, "{h:?}");
        assert_eq!(h[0].rule_id, "SECRET-PRIVATE-KEY");
        // Cùng một dòng với "\n" thoát (kiểu JSON của service account).
        let h = run("sa.json", &format!("{{\"private_key\": \"{}\"}}", pem.replace('\n', "\\n")));
        assert_eq!(h[0].rule_id, "SECRET-PRIVATE-KEY");
        // Chỉ có header trong code (ví dụ một hằng số so khớp) thì không phải lộ key.
        let header = format!("-----BEGIN {} KEY-----", "PRIVATE");
        assert!(run("x.rs", &format!("const H: &str = \"{header}\";")).is_empty());
    }

    #[test]
    fn firebase_web_config_ok() {
        let c = format!("const firebaseConfig = {{ apiKey: \"{}\", authDomain: \"x.firebaseapp.com\" }};", google_key());
        assert!(run("src/firebase.ts", &c).is_empty());
    }
}
