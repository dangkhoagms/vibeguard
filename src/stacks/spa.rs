//! React SPA / frontend chung (nhóm A).

use super::{hit, re};
use crate::rules::util::{is_client_file, is_js};
use crate::rules::{FileCtx, ProjectCtx};
use crate::ruledb::Hit;
use crate::walk::SourceFile;

pub fn check(f: &SourceFile, fc: &FileCtx, out: &mut Vec<Hit>) {
    let name = f.name();
    if name.starts_with("vite.config.") {
        re!(SM, r#"sourcemap\s*:\s*(?:true|['"]inline['"])"#);
        for (i, l) in f.content.lines().enumerate() {
            if SM.is_match(l) {
                out.push(hit("SPA-BUILD-SOURCEMAP", f, i, l));
            }
        }
        return;
    }
    if !is_js(&f.ext()) || !is_client_file(f, fc.is_vite()) {
        return;
    }
    re!(LS_TOKEN, r#"(?i)localStorage\.setItem\(\s*['"`][^'"`]*(?:token|jwt|access|refresh|auth|session)[^'"`]*['"`]"#);
    re!(ROLE_CHECK, r#"(?i)\b(?:role|user_?role|is_?admin)\s*(?:===?|!==?)\s*['"]\w+['"]|\bisAdmin\b"#);
    re!(DIRECT_WRITE, r"\.from\([^)]*\)\s*\.(?:update|delete|insert|upsert)\s*\(|\b(?:updateDoc|deleteDoc|setDoc|addDoc)\s*\(");
    let direct_write = DIRECT_WRITE.is_match(&f.content);
    let mut role_flagged = false;
    for (i, l) in f.content.lines().enumerate() {
        if LS_TOKEN.is_match(l) {
            out.push(hit("SPA-TOKEN-LOCALSTORAGE", f, i, l));
        }
        if direct_write && !role_flagged && ROLE_CHECK.is_match(l) {
            role_flagged = true;
            out.push(hit("SPA-CLIENT-ONLY-AUTH", f, i, l).medium().note("file vừa kiểm vai trò ở trình duyệt vừa ghi thẳng vào database"));
        }
    }
}

pub fn check_project(files: &[SourceFile], ctx: &ProjectCtx, out: &mut Vec<Hit>) {
    re!(ADMIN_ROUTE, r#"(?:path\s*[:=]\s*|<Route\s+path=|href=|to=)\s*\{?['"`]/admin"#);
    for p in ctx.projects.iter().filter(|p| p.stacks.iter().any(|d| matches!(d.stack, crate::detect::Stack::ReactSpa | crate::detect::Stack::VueSpa))) {
        let found = files.iter().filter(|f| p.contains(&f.rel) && is_js(&f.ext())).find_map(|f| {
            f.content.lines().enumerate().find(|(_, l)| ADMIN_ROUTE.is_match(l)).map(|(i, l)| hit("SPA-ADMIN-ROUTE-BUNDLED", f, i, l))
        });
        if let Some(h) = found {
            out.push(h);
        }
    }
}
