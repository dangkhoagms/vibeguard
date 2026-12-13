//! Hàm phụ dùng chung cho các luật.

use crate::walk::SourceFile;

/// Cắt dòng làm bằng chứng: bỏ khoảng trắng đầu cuối, tối đa 160 ký tự.
pub fn snippet(line: &str) -> String {
    let t = line.trim();
    if t.chars().count() > 160 {
        let s: String = t.chars().take(157).collect();
        format!("{s}…")
    } else {
        t.to_string()
    }
}

/// Số dòng (bắt đầu từ 1) của vị trí byte trong chuỗi.
pub fn line_of(content: &str, byte: usize) -> u32 {
    content[..byte.min(content.len())].bytes().filter(|&b| b == b'\n').count() as u32 + 1
}

/// Dòng có phải comment không (xấp xỉ, theo ngôn ngữ của file).
pub fn is_comment(line: &str, ext: &str) -> bool {
    let t = line.trim_start();
    match ext {
        "py" | "rb" | "sh" | "yml" | "yaml" | "toml" => t.starts_with('#'),
        "sql" => t.starts_with("--"),
        "php" => t.starts_with("//") || t.starts_with('#') || t.starts_with("/*") || t.starts_with('*'),
        _ => t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') || t.starts_with("<!--"),
    }
}

pub const JS_EXTS: &[&str] = &["js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts", "vue", "svelte", "astro"];
pub const CODE_EXTS: &[&str] = &[
    "js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts", "vue", "svelte", "astro", "py", "php", "rb", "go", "java",
    "kt", "cs", "rs",
];

pub fn is_js(ext: &str) -> bool {
    JS_EXTS.contains(&ext)
}

/// Có phải lockfile / file sinh tự động không (không quét secret, tránh báo nhầm hash).
pub fn is_generated(f: &SourceFile) -> bool {
    matches!(
        f.name(),
        "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "composer.lock"
            | "poetry.lock"
            | "Cargo.lock"
            | "Gemfile.lock"
            | "go.sum"
            | "bun.lock"
            | "uv.lock"
    ) || f.name().ends_with(".min.css")
        || f.name().ends_with(".map")
}

/// Code này có chạy ở trình duyệt không (xấp xỉ).
pub fn is_client_file(f: &SourceFile, is_vite: bool) -> bool {
    let rel = f.rel.to_ascii_lowercase();
    let ext = f.ext();
    let head: String = f.content.chars().take(300).collect();
    if head.contains("\"use client\"") || head.contains("'use client'") {
        return true;
    }
    if head.contains("\"use server\"") || head.contains("'use server'") || head.contains("import 'server-only'") {
        return false;
    }
    if is_vite && (rel.starts_with("src/") || rel.contains("/src/")) && is_js(&ext) && !rel.contains("server") {
        return true;
    }
    let server_markers = [
        "/api/", "/server/", "server/", "/backend/", "backend/", "supabase/functions/", "/functions/",
        "functions/", "/lib/server", "/routes/", "middleware.", "route.ts", "route.js", "server.ts", "server.js",
        ".server.",
    ];
    if rel.starts_with("api/") || server_markers.iter().any(|m| rel.contains(m) || rel.starts_with(m)) {
        return false;
    }
    if matches!(ext.as_str(), "vue" | "svelte" | "html" | "htm") {
        return true;
    }
    let client_dirs = ["components/", "public/", "static/", "hooks/"];
    if client_dirs.iter().any(|d| rel.starts_with(d) || rel.contains(&format!("/{d}"))) && is_js(&ext) {
        return true;
    }
    false
}

/// Giá trị giữ chỗ, không phải secret thật.
pub fn is_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    l.is_empty()
        || l.contains("xxxx")
        || l.contains("your")
        || l.contains("example")
        || l.contains("placeholder")
        || l.contains("changeme")
        || l.contains("replace")
        || l.contains("dummy")
        || l.contains("<")
        || l.contains("${")
        || l.contains("{{")
        || l.contains("...")
        || l.contains("****")
        || l.chars().all(|c| c == 'x' || c == '*' || c == '0' || c == '-' || c == '_')
}

/// Entropy Shannon (bit/ký tự).
pub fn entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let n = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Nguồn input người dùng chung cho mọi nền tảng.
pub const COMMON_SOURCES: &[&str] = &[
    "req.body", "req.query", "req.params", "req.headers", "request.body", "request.query", "request.params",
    "request.json", "request.form", "request.args", "request.GET", "request.POST", "request.data", "request.values",
    "$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$request->input", "$request->get", "$request->query", "searchParams",
    "params.", "formData", "ctx.query", "ctx.request.body", "event.body", "input(", "sys.argv",
];

/// Có nguồn dữ liệu người dùng nhập trong khoảng `window` dòng trước (cùng hàm, xấp xỉ).
pub fn user_input_near(lines: &[&str], idx: usize, window: usize) -> bool {
    user_input_near_in(lines, idx, window, COMMON_SOURCES)
}

pub fn user_input_near_in(lines: &[&str], idx: usize, window: usize, sources: &[&str]) -> bool {
    let start = idx.saturating_sub(window);
    lines[start..=idx.min(lines.len().saturating_sub(1))].iter().any(|l| sources.iter().any(|s| l.contains(s)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_detection() {
        let f = SourceFile::new("src/App.tsx", "export default function App(){}");
        assert!(is_client_file(&f, true));
        assert!(!is_client_file(&f, false));
        let f = SourceFile::new("app/api/x/route.ts", "'use client'");
        assert!(is_client_file(&f, false));
        let f = SourceFile::new("app/api/x/route.ts", "export async function GET(){}");
        assert!(!is_client_file(&f, true));
        let f = SourceFile::new("components/Nav.tsx", "x");
        assert!(is_client_file(&f, false));
    }

    #[test]
    fn entropy_values() {
        assert!(entropy("aaaaaaaaaaaaaaaaaaaa") < 1.0);
        assert!(entropy("q8Zr2LmX9vB4nT7kW1pS") > 4.0);
    }
}
