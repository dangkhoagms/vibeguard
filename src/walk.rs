//! Duyệt file: tôn trọng .gitignore khi có git, bỏ thư mục phụ thuộc/build, file nhị phân và file lớn.

use std::path::{Path, PathBuf};

/// Thư mục không bao giờ quét (DESIGN.md mục 3, luồng quét bước 2).
pub const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "vendor",
    "dist",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".output",
    ".vercel",
    ".turbo",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    "coverage",
    ".vibeguard",
    "vibeguard-reports",
];

pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SourceFile {
    /// Đường dẫn tương đối so với gốc quét, dùng dấu `/`.
    pub rel: String,
    pub content: String,
}

impl SourceFile {
    pub fn new(rel: impl Into<String>, content: impl Into<String>) -> SourceFile {
        SourceFile { rel: rel.into(), content: content.into() }
    }
    pub fn name(&self) -> &str {
        self.rel.rsplit('/').next().unwrap_or(&self.rel)
    }
    /// Đuôi file viết thường, không có dấu chấm.
    pub fn ext(&self) -> String {
        let n = self.name();
        match n.rfind('.') {
            Some(i) if i > 0 => n[i + 1..].to_ascii_lowercase(),
            _ => String::new(),
        }
    }
    pub fn is_env_file(&self) -> bool {
        is_env_name(self.name())
    }
}

/// `.env`, `.env.local`, `.env.production`… nhưng không phải `.env.example`.
pub fn is_env_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if !(n == ".env" || n.starts_with(".env.")) {
        return false;
    }
    !["example", "sample", "template", "dist", "defaults", "schema"]
        .iter()
        .any(|s| n.ends_with(&format!(".{s}")))
}

#[derive(Debug, Default)]
pub struct WalkResult {
    pub files: Vec<PathBuf>,
    pub skipped_large: usize,
    pub skipped_binary: usize,
    /// File bị bỏ vì lớn hoặc nhị phân: không đọc nội dung, nhưng luật theo đường dẫn vẫn cần (backup .zip/.sql…).
    pub other: Vec<PathBuf>,
}

pub fn rel_path(root: &Path, p: &Path) -> String {
    let r = p.strip_prefix(root).unwrap_or(p);
    r.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Liệt kê file cần quét. Khi gốc nằm trong repo git, file bị .gitignore bỏ qua sẽ không quét
/// (file nhạy cảm đã commit được kiểm riêng bằng `git ls-files`).
pub fn walk(root: &Path, is_excluded: &dyn Fn(&str) -> bool) -> WalkResult {
    let mut res = WalkResult::default();
    let walker = ignore::WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .git_exclude(true)
        .git_global(false)
        .ignore(false)
        .parents(true)
        .require_git(true)
        .follow_links(false)
        .filter_entry(|e| {
            if e.file_type().is_some_and(|t| t.is_dir()) && e.depth() > 0 {
                let n = e.file_name().to_string_lossy();
                return !SKIP_DIRS.contains(&n.as_ref());
            }
            true
        })
        .build();
    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let p = entry.path();
        if is_excluded(&rel_path(root, p)) {
            continue;
        }
        let is_sql = p.extension().is_some_and(|e| e.eq_ignore_ascii_case("sql"));
        if let Ok(md) = entry.metadata()
            && md.len() > MAX_FILE_BYTES
            && !is_sql
        {
            res.skipped_large += 1;
            res.other.push(p.to_path_buf());
            continue;
        }
        if has_binary_ext(p) {
            res.skipped_binary += 1;
            res.other.push(p.to_path_buf());
            continue;
        }
        res.files.push(p.to_path_buf());
    }
    res.files.sort();
    res
}

fn has_binary_ext(p: &Path) -> bool {
    const BIN: &[&str] = &[
        "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "tiff", "avif", "heic", "psd", "pdf", "zip", "gz", "tgz",
        "bz2", "xz", "7z", "rar", "jar", "war", "class", "so", "dylib", "dll", "exe", "bin", "o", "a", "wasm", "woff",
        "woff2", "ttf", "otf", "eot", "mp3", "mp4", "mov", "avi", "webm", "wav", "ogg", "flac", "sqlite", "db", "pyc",
        "lockb",
    ];
    p.extension()
        .map(|e| BIN.contains(&e.to_string_lossy().to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// Đọc file dạng văn bản; trả None nếu là file nhị phân (có byte NUL trong 8 KB đầu).
pub fn read_text(p: &Path) -> Option<String> {
    let bytes = std::fs::read(p).ok()?;
    let head = &bytes[..bytes.len().min(8192)];
    if head.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_names() {
        assert!(is_env_name(".env"));
        assert!(is_env_name(".env.local"));
        assert!(is_env_name(".env.production"));
        assert!(!is_env_name(".env.example"));
        assert!(!is_env_name(".environment.ts"));
        assert!(!is_env_name("env.ts"));
    }
}
