//! Next.js (nhóm A).

use super::{JS_AUTH, JS_WRITE, export_blocks, hit, re};
use crate::detect::Stack;
use crate::rules::util::{is_js, snippet};
use crate::rules::{FileCtx, ProjectCtx};
use crate::ruledb::Hit;
use crate::walk::SourceFile;
use std::collections::BTreeMap;

fn head_has(f: &SourceFile, d: &str) -> bool {
    let head: String = f.content.chars().take(400).collect();
    head.contains(&format!("'{d}'")) || head.contains(&format!("\"{d}\""))
}

pub fn is_route_file(local: &str) -> bool {
    let n = local.rsplit('/').next().unwrap_or(local);
    ((local.starts_with("app/") || local.starts_with("src/app/")) && n.starts_with("route.")) || local.starts_with("pages/api/") || local.starts_with("src/pages/api/")
}

pub fn check(f: &SourceFile, fc: &FileCtx, out: &mut Vec<Hit>) {
    let ext = f.ext();
    let local = fc.local(&f.rel);
    let name = f.name();

    if name.starts_with("next.config.") {
        re!(ANY_HOST, r#"hostname\s*:\s*['"]\*\*?['"]|domains\s*:\s*\[[^\]]*['"]\*['"]"#);
        re!(SOURCEMAP, r"productionBrowserSourceMaps\s*:\s*true");
        for (i, l) in f.content.lines().enumerate() {
            if ANY_HOST.is_match(l) {
                out.push(hit("NEXT-IMAGE-ANY-HOST", f, i, l));
            }
            if SOURCEMAP.is_match(l) {
                out.push(hit("NEXT-PROD-SOURCEMAP", f, i, l));
            }
        }
        return;
    }
    if !is_js(&ext) {
        return;
    }

    // Server Action: file 'use server', hàm export ghi dữ liệu mà không kiểm phiên.
    if head_has(f, "use server") {
        for (i, fname, body) in export_blocks(&f.content) {
            if JS_WRITE.is_match(&body) && !JS_AUTH.is_match(&body) {
                let line = f.content.lines().nth(i).unwrap_or("");
                out.push(hit("NEXT-ACTION-NOAUTH", f, i, line).medium().note(format!("server action `{fname}`")));
            }
        }
    }

    // Route handler ghi dữ liệu mà không kiểm phiên.
    if is_route_file(local) && !local.contains("[...nextauth]") && !local.contains("/auth/") {
        if local.contains("pages/api/") {
            if JS_WRITE.is_match(&f.content) && !JS_AUTH.is_match(&f.content) {
                let (i, l) = f.content.lines().enumerate().find(|(_, l)| l.contains("export default")).unwrap_or((0, ""));
                out.push(hit("NEXT-ROUTE-NOAUTH", f, i, l).medium());
            }
        } else {
            for (i, fname, body) in export_blocks(&f.content) {
                if matches!(fname.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") && JS_WRITE.is_match(&body) && !JS_AUTH.is_match(&body) {
                    let line = f.content.lines().nth(i).unwrap_or("");
                    out.push(hit("NEXT-ROUTE-NOAUTH", f, i, line).medium().note(format!("{fname} {local}")));
                }
            }
        }
    }

    // 'use client' dùng thẳng secret phía server.
    if head_has(f, "use client") {
        re!(SERVER_ENV, r"process\.env\.([A-Z][A-Z0-9_]*)");
        re!(SERVER_IMPORT, r#"from\s+['"](@prisma/client|pg|mysql2(?:/promise)?|mongoose|mongodb|server-only|drizzle-orm/[\w-]+|@neondatabase/serverless|firebase-admin)['"]"#);
        for (i, l) in f.content.lines().enumerate() {
            if let Some(c) = SERVER_ENV.captures(l) {
                let v = &c[1];
                if !v.starts_with("NEXT_PUBLIC_") && v != "NODE_ENV" && !v.contains("SERVICE_ROLE") {
                    out.push(hit("NEXT-CLIENT-SECRET-IMPORT", f, i, l).medium().note(format!("dùng process.env.{v} trong component client")));
                }
            }
            if let Some(c) = SERVER_IMPORT.captures(l) {
                out.push(hit("NEXT-CLIENT-SECRET-IMPORT", f, i, l).note(format!("component client import `{}`", &c[1])));
            }
        }
    }
}

/// Đọc import tương đối / alias `@/` của file client rồi xem module đó có dùng secret phía server không.
fn resolve<'a>(map: &BTreeMap<&str, &'a SourceFile>, root: &str, from: &str, spec: &str) -> Option<&'a SourceFile> {
    let base = if let Some(rest) = spec.strip_prefix("@/").or_else(|| spec.strip_prefix("~/")) {
        vec![join(root, rest), join(root, &format!("src/{rest}"))]
    } else if spec.starts_with("./") || spec.starts_with("../") {
        let dir = from.rfind('/').map(|i| &from[..i]).unwrap_or("");
        vec![normalize(&format!("{dir}/{spec}"))]
    } else {
        return None;
    };
    for b in base {
        for suf in ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", "/index.ts", "/index.tsx", "/index.js"] {
            if let Some(f) = map.get(format!("{b}{suf}").as_str()) {
                return Some(f);
            }
        }
    }
    None
}

fn join(a: &str, b: &str) -> String {
    if a.is_empty() { b.to_string() } else { format!("{a}/{b}") }
}

fn normalize(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

pub fn check_project(files: &[SourceFile], ctx: &ProjectCtx, out: &mut Vec<Hit>) {
    let map: BTreeMap<&str, &SourceFile> = files.iter().map(|f| (f.rel.as_str(), f)).collect();
    re!(IMPORT, r#"(?m)^\s*import\s+[^'"]*from\s+['"]([^'"]+)['"]"#);
    re!(SECRET_USE, r"process\.env\.(?:[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|DATABASE_URL|API_KEY)[A-Z0-9_]*)|new PrismaClient|service_role");
    for p in ctx.projects.iter().filter(|p| p.has(Stack::NextJs)) {
        let mine: Vec<&SourceFile> = files.iter().filter(|f| p.contains(&f.rel) && crate::detect::project_for(&ctx.projects, &f.rel).is_some_and(|q| q.root == p.root)).collect();

        // Import module server từ file client
        for f in mine.iter().filter(|f| is_js(&f.ext()) && head_has(f, "use client")) {
            for (i, l) in f.content.lines().enumerate() {
                if let Some(c) = IMPORT.captures(l)
                    && let Some(m) = resolve(&map, &p.root, &f.rel, &c[1])
                    && !head_has(m, "use server")
                    && let Some(sm) = SECRET_USE.find(&m.content)
                {
                    out.push(Hit::new("NEXT-CLIENT-SECRET-IMPORT", &f.rel, Some(i as u32 + 1), snippet(l)).note(format!("{} dùng `{}`", m.rel, sm.as_str())));
                }
            }
        }

        // Middleware kiểm đăng nhập nhưng route không tự kiểm lại
        let mw = mine.iter().find(|f| {
            let local = p.local(&f.rel);
            local.starts_with("middleware.") || local.starts_with("src/middleware.")
        });
        if let Some(mw) = mw
            && (JS_AUTH.is_match(&mw.content) || mw.content.contains("getToken") || mw.content.contains("/login") || mw.content.contains("session"))
        {
            let unguarded: Vec<String> = mine
                .iter()
                .filter(|f| is_route_file(p.local(&f.rel)) && !p.local(&f.rel).contains("/auth/") && !JS_AUTH.is_match(&f.content))
                .map(|f| p.local(&f.rel).to_string())
                .collect();
            if !unguarded.is_empty() {
                let shown: Vec<_> = unguarded.iter().take(5).cloned().collect();
                let more = if unguarded.len() > 5 { format!(" và {} route khác", unguarded.len() - 5) } else { String::new() };
                out.push(
                    Hit::new("NEXT-MIDDLEWARE-ONLY-AUTH", &mw.rel, None, "middleware có kiểm đăng nhập")
                        .medium()
                        .note(format!("route không tự kiểm lại: {}{more}", shown.join(", "))),
                );
            }
        }
    }
}
