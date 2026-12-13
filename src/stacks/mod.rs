//! Luật riêng theo nền tảng (DESIGN.md mục 4.7). Chỉ chạy khi file thuộc dự án con đã nhận ra nền tảng đó.

pub mod django;
pub mod express;
pub mod fastapi;
pub mod flask;
pub mod groupb;
pub mod laravel;
pub mod nextjs;
pub mod php;
pub mod spa;

use crate::detect::Stack;
use crate::rules::util::snippet;
use crate::rules::{FileCtx, ProjectCtx};
use crate::ruledb::Hit;
use crate::walk::SourceFile;
use regex::Regex;
use std::sync::LazyLock;

pub const RULE_IDS: &[&str] = &[
    "DEP-MUST-PATCH",
    // Next.js
    "NEXT-ACTION-NOAUTH",
    "NEXT-ROUTE-NOAUTH",
    "NEXT-MIDDLEWARE-ONLY-AUTH",
    "NEXT-CLIENT-SECRET-IMPORT",
    "NEXT-IMAGE-ANY-HOST",
    "NEXT-PROD-SOURCEMAP",
    // React SPA
    "SPA-CLIENT-ONLY-AUTH",
    "SPA-TOKEN-LOCALSTORAGE",
    "SPA-BUILD-SOURCEMAP",
    "SPA-ADMIN-ROUTE-BUNDLED",
    // Express
    "EXP-STATIC-ROOT",
    "EXP-NOSQL-INJECTION",
    "EXP-PATH-TRAVERSAL",
    "EXP-SESSION-WEAK",
    "EXP-NO-RATE-LIMIT-LOGIN",
    "EXP-NO-HELMET",
    // Laravel
    "LARA-DEBUG-PROD",
    "LARA-APP-KEY",
    "LARA-RAW-SQL",
    "LARA-MASS-ASSIGN",
    "LARA-BLADE-RAW",
    "LARA-ROUTE-NOAUTH",
    "LARA-DEVTOOLS-PROD",
    "LARA-ENV-IN-PUBLIC",
    // PHP thuần
    "PHP-SQLI-MYSQLI",
    "PHP-INCLUDE-INPUT",
    "PHP-DISPLAY-ERRORS",
    "PHP-WEAK-PASSWORD",
    "PHP-UPLOAD-NOCHECK",
    "PHP-SESSION-FIXATION",
    // Django
    "DJ-DEBUG-TRUE",
    "DJ-SECRET-KEY",
    "DJ-ALLOWED-HOSTS-ALL",
    "DJ-RAW-SQL",
    "DJ-MARK-SAFE",
    "DJ-CSRF-EXEMPT",
    "DJ-DRF-ALLOWANY",
    // Flask
    "FLASK-DEBUG",
    "FLASK-SSTI",
    "FLASK-SECRET-KEY",
    "FLASK-SEND-FILE",
    // FastAPI
    "FAPI-NOAUTH-WRITE",
    "FAPI-CORS-CREDS-ALL",
    "FAPI-DOCS-PROD",
    "FAPI-RAW-SQL",
    // Nhóm B
    "NUXT-PUBLIC-SECRET",
    "NUXT-SERVER-NOAUTH",
    "SVK-PUBLIC-ENV-SECRET",
    "SVK-ENDPOINT-NOAUTH",
    "NEST-NO-GUARD",
    "NEST-VALIDATION-WHITELIST",
    "RAILS-MASTER-KEY",
    "RAILS-PERMIT-ALL",
    "RAILS-RAW-SQL",
    "RAILS-HTML-SAFE",
    "SPRING-ACTUATOR-OPEN",
    "SPRING-H2-CONSOLE",
    "SPRING-NATIVE-QUERY",
    "SPRING-CSRF-OFF",
    "ASPNET-DEV-EXCEPTION",
    "ASPNET-RAW-SQL",
    "ASPNET-CONNSTR-COMMITTED",
    "GO-SQL-SPRINTF",
    "GO-GIN-DEBUG",
    "GO-TLS-SKIP",
    "STATIC-SECRET-IN-JS",
    "STATIC-NO-SEC-HEADERS",
];

macro_rules! re {
    ($name:ident, $pat:expr) => {
        pub(crate) static $name: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new($pat).unwrap());
    };
}
pub(crate) use re;

/// Ghi dữ liệu trong JS/TS (ORM, query builder, Supabase, Firebase, SQL). Cố ý không khớp Map.set, hash.update…
pub static JS_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\.(?:insert|upsert|create|createMany|updateMany|deleteMany|destroy|findByIdAndUpdate|findOneAndUpdate|findByIdAndDelete|findOneAndDelete|updateOne|deleteOne|insertOne|insertMany)\s*\(|\.(?:update|delete)\s*\(\s*\{|\.from\([^)]*\)\s*\.(?:update|delete|insert|upsert)\s*\(|\b(?:db|tx|trx|knex)\.(?:update|delete|insert)\s*\(|\.save\s*\(\s*\)|\b(?:addDoc|setDoc|updateDoc|deleteDoc)\s*\(|(?i:\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b)"#).unwrap()
});
/// Kiểm phiên đăng nhập trong JS/TS (Auth.js, Clerk, Supabase, Lucia, Better Auth, Kinde, iron-session…).
pub static JS_AUTH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bauth\s*\(\s*\)|getServerSession|currentUser\s*\(|\bgetUser\s*\(|getSession\s*\(|requireUser|requireAuth|requireSession|verifySession|validateRequest|getKindeServerSession|getIronSession|auth\.api\.getSession|\bauth\.protect|withAuth|isAuthenticated|checkAuth|ensureAuth|getAuth\s*\(|verifyToken|jwt\.verify|locals\.(?:user|session|auth)|event\.context\.(?:user|auth|session)|getUserSession|requireUserSession|serverSupabaseUser|constructEvent|verifySignature|verifyWebhook|svix").unwrap()
});

pub fn hit(id: &'static str, f: &SourceFile, idx: usize, line: &str) -> Hit {
    Hit::new(id, &f.rel, Some(idx as u32 + 1), snippet(line))
}

/// Chia file JS/TS thành các khối theo `export`: (dòng bắt đầu, tên, thân).
pub fn export_blocks(content: &str) -> Vec<(usize, String, String)> {
    re!(EXPORT, r"^export\s+(?:default\s+)?(?:async\s+)?(?:function\s*\*?\s*(\w*)|const\s+(\w+)\s*(?::[^=]+)?=)");
    let lines: Vec<&str> = content.lines().collect();
    let starts: Vec<(usize, String)> = lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| EXPORT.captures(l).map(|c| (i, c.get(1).or(c.get(2)).map(|m| m.as_str().to_string()).unwrap_or_default())))
        .collect();
    starts
        .iter()
        .enumerate()
        .map(|(k, (i, name))| {
            let end = starts.get(k + 1).map(|s| s.0).unwrap_or(lines.len());
            (*i, name.clone(), lines[*i..end].join("\n"))
        })
        .collect()
}

pub fn check_file(f: &SourceFile, fc: &FileCtx, out: &mut Vec<Hit>) {
    if fc.stacks.is_empty() {
        return;
    }
    if fc.has(Stack::NextJs) {
        nextjs::check(f, fc, out);
    }
    if fc.stacks.iter().any(|s| s.is_frontend() && *s != Stack::Static) {
        spa::check(f, fc, out);
    }
    if fc.has(Stack::Express) || fc.has(Stack::Fastify) || fc.has(Stack::NestJs) {
        express::check(f, fc, out);
    }
    if fc.has(Stack::Laravel) {
        laravel::check(f, fc, out);
    }
    if fc.has(Stack::PhpPlain) {
        php::check(f, fc, out);
    }
    if fc.has(Stack::Django) {
        django::check(f, fc, out);
    }
    if fc.has(Stack::Flask) {
        flask::check(f, fc, out);
    }
    if fc.has(Stack::FastApi) {
        fastapi::check(f, fc, out);
    }
    groupb::check(f, fc, out);
}

pub fn check_project(files: &[SourceFile], ctx: &ProjectCtx, out: &mut Vec<Hit>) {
    // DEP-MUST-PATCH theo phiên bản nhận diện được
    for p in &ctx.projects {
        for d in &p.stacks {
            if let Some(v) = &d.version
                && let Some(a) = crate::mustpatch::check(d.stack, v)
            {
                let file = d.version_file.clone().unwrap_or_else(|| p.root.clone());
                let h = Hit::new("DEP-MUST-PATCH", &file, None, format!("{} {v}", d.stack.name()))
                    .note(format!("{}: {}; nâng lên {}", a.id, a.summary_vi, a.fixed));
                out.push(if d.exact { h } else { h.medium().note(format!("{}: {}; nâng lên {} (phiên bản đọc từ khoảng trong package.json, cần kiểm lockfile)", a.id, a.summary_vi, a.fixed)) });
            }
        }
    }
    nextjs::check_project(files, ctx, out);
    express::check_project(files, ctx, out);
    laravel::check_project(files, ctx, out);
    spa::check_project(files, ctx, out);
    fastapi::check_project(files, ctx, out);
    groupb::check_project(files, ctx, out);
}
