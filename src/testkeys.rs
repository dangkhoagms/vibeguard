//! Key giả dựng lúc chạy test, để repo không chứa chuỗi trông như secret thật
//! (tránh bị push protection chặn và tránh dạy người đọc copy key).

use base64::Engine;

fn rand_alnum(seed: u64, n: usize) -> String {
    const CS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut x = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            CS[((x >> 33) % CS.len() as u64) as usize] as char
        })
        .collect()
}

pub fn openai_key() -> String {
    format!("sk-{}-{}", "proj", rand_alnum(1, 48))
}
pub fn anthropic_key() -> String {
    format!("sk-{}-api03-{}", "ant", rand_alnum(2, 90))
}
pub fn stripe_live_key() -> String {
    format!("sk_{}_{}", "live", rand_alnum(3, 32))
}
pub fn stripe_publishable_key() -> String {
    format!("pk_{}_{}", "live", rand_alnum(4, 32))
}
pub fn github_token() -> String {
    format!("gh{}_{}", "p", rand_alnum(5, 36))
}
pub fn aws_access_key() -> String {
    format!("AK{}{}", "IA", rand_alnum(6, 16).to_ascii_uppercase())
}
pub fn google_key() -> String {
    format!("AI{}{}", "za", rand_alnum(7, 35))
}
/// PEM giả: header + 3 dòng base64 64 ký tự.
pub fn private_key_pem() -> String {
    let kind = "RSA PRIVATE";
    let body: Vec<String> = (0..3).map(|i| rand_alnum(20 + i, 64)).collect();
    format!("-----BEGIN {kind} KEY-----\n{}\n-----END {kind} KEY-----\n", body.join("\n"))
}

pub fn high_entropy() -> String {
    rand_alnum(8, 40)
}

pub fn fake_jwt(role: &str) -> String {
    let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = e.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = e.encode(format!(r#"{{"iss":"supabase","ref":"abcdefghijklmnop","role":"{role}","iat":1700000000,"exp":2000000000}}"#));
    format!("{header}.{payload}.{}", rand_alnum(9, 43))
}

/// Thay các dấu `__FAKE_<TÊN>__` trong fixture bằng key giả.
pub fn fill_placeholders(s: &str) -> String {
    s.replace("__FAKE_OPENAI__", &openai_key())
        .replace("__FAKE_ANTHROPIC__", &anthropic_key())
        .replace("__FAKE_STRIPE_LIVE__", &stripe_live_key())
        .replace("__FAKE_STRIPE_PK__", &stripe_publishable_key())
        .replace("__FAKE_GITHUB__", &github_token())
        .replace("__FAKE_AWS__", &aws_access_key())
        .replace("__FAKE_GOOGLE__", &google_key())
        .replace("__FAKE_ENTROPY__", &high_entropy())
        .replace("__FAKE_JWT_SERVICE__", &fake_jwt("service_role"))
        .replace("__FAKE_JWT_ANON__", &fake_jwt("anon"))
        .replace("__FAKE_PRIVATE_KEY__", &private_key_pem())
}
