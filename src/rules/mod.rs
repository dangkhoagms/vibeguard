//! Bộ luật quét mã nguồn (DESIGN.md mục 4.1–4.3).

pub mod code;
pub mod firebase;
pub mod secrets;
pub mod supabase;
pub mod util;

use crate::detect::{self, Project, Stack};
use crate::ruledb::Hit;
use crate::walk::SourceFile;
use std::collections::BTreeSet;
use std::sync::LazyLock;

/// Mọi luật quét mã nguồn mà động cơ cài đặt.
pub const RULE_IDS: &[&str] = &[
    "SECRET-PROVIDER-KEY",
    "SECRET-PRIVATE-KEY",
    "SECRET-PUBLIC-ENV",
    "SECRET-ENV-COMMITTED",
    "SECRET-HARDCODED-PASSWORD",
    "SECRET-HIGH-ENTROPY",
    "SUPA-SERVICE-ROLE-CLIENT",
    "SUPA-RLS-DISABLED",
    "SUPA-RLS-NO-POLICY",
    "SUPA-POLICY-TRUE",
    "SUPA-RPC-DEFINER",
    "FIREBASE-RULES-OPEN",
    "CODE-SQLI-CONCAT",
    "CODE-EVAL",
    "CODE-CMD-INJECTION",
    "CODE-XSS-SINK",
    "CODE-CORS-WILDCARD",
    "CODE-TLS-OFF",
    "CODE-JWT-NOVERIFY",
    "CODE-WEAK-HASH",
];

/// Thông tin cấp dự án dùng chung cho các luật.
#[derive(Debug, Default, Clone)]
pub struct ProjectCtx {
    /// Dự án dùng Supabase (có thư mục supabase/ hoặc gói @supabase/*).
    pub uses_supabase: bool,
    /// Các dự án con và nền tảng nhận diện được (mục 4.7).
    pub projects: Vec<Project>,
    /// File .env* đang bị git theo dõi.
    pub committed_env: BTreeSet<String>,
}

impl ProjectCtx {
    pub fn from_files(files: &[SourceFile]) -> ProjectCtx {
        let projects = detect::detect(files);
        let mut uses_supabase = projects.iter().any(|p| p.has(Stack::Supabase));
        for f in files {
            if f.rel.starts_with("supabase/") || f.rel.contains("/supabase/") {
                uses_supabase = true;
            }
        }
        ProjectCtx { uses_supabase, projects, committed_env: BTreeSet::new() }
    }

    pub fn file<'a>(&'a self, rel: &str) -> FileCtx<'a> {
        FileCtx { project: detect::project_for(&self.projects, rel), stacks: detect::stacks_for(&self.projects, rel), ctx: self }
    }
}

/// Ngữ cảnh của một file: dự án con chứa nó và các nền tảng áp dụng.
pub struct FileCtx<'a> {
    pub project: Option<&'a Project>,
    pub stacks: Vec<Stack>,
    pub ctx: &'a ProjectCtx,
}

static EMPTY: LazyLock<ProjectCtx> = LazyLock::new(ProjectCtx::default);

impl FileCtx<'static> {
    /// Không biết nền tảng (dùng trong test và khi quét một đoạn code lẻ).
    pub fn none() -> FileCtx<'static> {
        FileCtx { project: None, stacks: vec![], ctx: &EMPTY }
    }
}

impl FileCtx<'_> {
    pub fn has(&self, s: Stack) -> bool {
        self.stacks.contains(&s)
    }
    /// Dự án Vite: mọi thứ trong src/ chạy ở trình duyệt.
    pub fn is_vite(&self) -> bool {
        self.has(Stack::ReactSpa) || self.has(Stack::VueSpa) || self.project.is_some_and(|p| p.has_dep("vite") && !p.has(Stack::Laravel))
    }
    pub fn has_dep(&self, d: &str) -> bool {
        self.project.is_some_and(|p| p.has_dep(d))
    }
    /// Nguồn input người dùng theo nền tảng của file (cộng danh sách chung).
    pub fn input_sources(&self) -> Vec<&'static str> {
        let mut v: Vec<&'static str> = util::COMMON_SOURCES.to_vec();
        for s in &self.stacks {
            v.extend_from_slice(s.input_sources());
        }
        v
    }
    /// Nền tảng "chính" của file để chọn cách sửa phù hợp: nền tảng đầu tiên cùng ngôn ngữ với file.
    pub fn primary(&self, f: &SourceFile) -> Option<Stack> {
        let ext = if f.is_env_file() { "env".to_string() } else { f.ext() };
        self.stacks.iter().copied().find(|s| s.speaks(&ext))
    }
    pub fn local<'b>(&self, rel: &'b str) -> &'b str {
        match self.project {
            Some(p) => p.local(rel),
            None => rel,
        }
    }
}

/// Chạy mọi luật cấp file.
pub fn run_file(f: &SourceFile, ctx: &ProjectCtx) -> Vec<Hit> {
    let fc = ctx.file(&f.rel);
    let mut out = Vec::new();
    secrets::check(f, &fc, &mut out);
    firebase::check(f, &mut out);
    code::check(f, &fc, &mut out);
    crate::stacks::check_file(f, &fc, &mut out);
    if fc.has(Stack::WordPress) {
        crate::wordpress::check(f, &fc, &mut out);
        // wp-config.php vốn phải chứa mật khẩu DB và salt: chỉ nguy hiểm khi bị commit (WP-CONFIG-COMMITTED).
        if f.name() == "wp-config.php" {
            out.retain(|h| !matches!(h.rule_id, "SECRET-HARDCODED-PASSWORD" | "SECRET-HIGH-ENTROPY"));
        }
    }
    if let Some(s) = fc.primary(f) {
        for h in out.iter_mut() {
            h.stack_key.get_or_insert(s.key());
        }
    }
    out
}

/// Luật cần nhìn nhiều file cùng lúc (migration Supabase, route chỉ dựa vào middleware…).
pub fn run_project(files: &[SourceFile], ctx: &ProjectCtx) -> Vec<Hit> {
    let mut out = Vec::new();
    supabase::check_migrations(files, ctx, &mut out);
    crate::stacks::check_project(files, ctx, &mut out);
    out
}

/// Luật riêng của nền tảng thay cho luật chung khi cùng file, cùng dòng (tránh báo hai lần).
pub const SUPERSEDES: &[(&str, &str)] = &[
    ("LARA-RAW-SQL", "CODE-SQLI-CONCAT"),
    ("DJ-RAW-SQL", "CODE-SQLI-CONCAT"),
    ("FAPI-RAW-SQL", "CODE-SQLI-CONCAT"),
    ("PHP-SQLI-MYSQLI", "CODE-SQLI-CONCAT"),
    ("GO-SQL-SPRINTF", "CODE-SQLI-CONCAT"),
    ("FAPI-CORS-CREDS-ALL", "CODE-CORS-WILDCARD"),
    ("PHP-WEAK-PASSWORD", "CODE-WEAK-HASH"),
    ("GO-TLS-SKIP", "CODE-TLS-OFF"),
    ("DJ-SECRET-KEY", "SECRET-HIGH-ENTROPY"),
    ("DJ-SECRET-KEY", "SECRET-HARDCODED-PASSWORD"),
    ("FLASK-SECRET-KEY", "SECRET-HIGH-ENTROPY"),
    ("FLASK-SECRET-KEY", "SECRET-HARDCODED-PASSWORD"),
    ("LARA-APP-KEY", "SECRET-HIGH-ENTROPY"),
    ("ASPNET-CONNSTR-COMMITTED", "SECRET-HARDCODED-PASSWORD"),
    ("STATIC-SECRET-IN-JS", "SECRET-PROVIDER-KEY"),
    ("NEXT-CLIENT-SECRET-IMPORT", "SUPA-SERVICE-ROLE-CLIENT"),
    ("EXP-SESSION-WEAK", "SECRET-HIGH-ENTROPY"),
    ("EXP-SESSION-WEAK", "SECRET-HARDCODED-PASSWORD"),
    ("NUXT-PUBLIC-SECRET", "SECRET-HIGH-ENTROPY"),
    ("SVK-PUBLIC-ENV-SECRET", "SECRET-PUBLIC-ENV"),
    ("RAILS-RAW-SQL", "CODE-SQLI-CONCAT"),
    ("ASPNET-RAW-SQL", "CODE-SQLI-CONCAT"),
    ("SPRING-NATIVE-QUERY", "CODE-SQLI-CONCAT"),
    ("MAL-OBFUSCATED-EVAL", "CODE-EVAL"),
    ("MAL-WEBSHELL-SIG", "CODE-CMD-INJECTION"),
    ("MAL-WEBSHELL-SIG", "CODE-EVAL"),
    ("WP-FILE-INCLUDE", "PHP-INCLUDE-INPUT"),
    ("WP-SQLI-NO-PREPARE", "CODE-SQLI-CONCAT"),
    ("WP-UNSAFE-UPLOAD", "PHP-UPLOAD-NOCHECK"),
];

pub fn apply_supersede(hits: Vec<Hit>) -> Vec<Hit> {
    let mut winners: BTreeSet<(&'static str, String, Option<u32>)> = BTreeSet::new();
    for h in &hits {
        for (win, lose) in SUPERSEDES {
            if h.rule_id == *win {
                winners.insert((lose, h.file.clone(), h.line));
            }
        }
    }
    hits.into_iter().filter(|h| !winners.contains(&(h.rule_id, h.file.clone(), h.line))).collect()
}
