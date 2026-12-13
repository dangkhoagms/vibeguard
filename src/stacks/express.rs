//! Express / Fastify / NestJS phần dùng chung (nhóm A).

use super::{hit, re};
use crate::detect::Stack;
use crate::rules::util::{is_client_file, is_js, user_input_near_in};
use crate::rules::{FileCtx, ProjectCtx};
use crate::ruledb::Hit;
use crate::walk::SourceFile;

pub fn check(f: &SourceFile, fc: &FileCtx, out: &mut Vec<Hit>) {
    if !is_js(&f.ext()) || is_client_file(f, fc.is_vite()) {
        return;
    }
    let sources = fc.input_sources();
    let lines: Vec<&str> = f.content.lines().collect();
    re!(STATIC_ROOT, r#"express\.static\(\s*(?:['"]\.\/?['"]|__dirname\s*\)|process\.cwd\(\)\s*\)|path\.(?:join|resolve)\(\s*__dirname\s*(?:,\s*['"]\.\.?\/?['"])?\s*\))"#);
    re!(NOSQL, r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments)\(\s*(?:req|request)\.(?:body|query)\s*[,)]|\.(?:find|findOne)\(\s*\{[^}]*:\s*(?:req|request)\.(?:body|query)\.\w+\s*\}");
    re!(PATH_SINK, r"(?:res\.sendFile|res\.download|fs\.(?:readFile|readFileSync|createReadStream|unlink|unlinkSync|writeFile|writeFileSync)|reply\.sendFile)\s*\(");
    re!(PATH_SAFE, r"path\.basename|\.startsWith\(|root\s*:|normalize\(.*\)\.startsWith|sanitize");
    re!(SESSION, r"(?:session|cookieSession|cookie-session)\s*\(\s*\{");
    re!(WEAK_SECRET, r#"secret\s*:\s*['"]([^'"]{0,24})['"]"#);
    for (i, l) in lines.iter().enumerate() {
        if STATIC_ROOT.is_match(l) {
            out.push(hit("EXP-STATIC-ROOT", f, i, l));
        }
        if NOSQL.is_match(l) {
            out.push(hit("EXP-NOSQL-INJECTION", f, i, l));
        }
        if PATH_SINK.is_match(l) && (l.contains("req.") || l.contains("request.") || user_input_near_in(&lines, i, 3, &sources)) {
            let ctx_win = lines[i.saturating_sub(5)..=i].join("\n");
            if !PATH_SAFE.is_match(&ctx_win) {
                out.push(hit("EXP-PATH-TRAVERSAL", f, i, l).medium());
            }
        }
        if SESSION.is_match(l) {
            let block = lines[i..lines.len().min(i + 12)].join("\n");
            let weak_secret = WEAK_SECRET.captures(&block).map(|c| c[1].to_string());
            let mut problems = Vec::new();
            if let Some(s) = &weak_secret {
                problems.push(format!("secret ngắn/cố định ({} ký tự)", s.len()));
            }
            if block.contains("secure: false") || block.contains("secure:false") {
                problems.push("cookie secure: false".into());
            }
            if block.contains("httpOnly: false") || block.contains("httpOnly:false") {
                problems.push("httpOnly: false".into());
            }
            if !problems.is_empty() {
                out.push(hit("EXP-SESSION-WEAK", f, i, l).note(problems.join("; ")));
            }
        }
    }
}

pub fn check_project(files: &[SourceFile], ctx: &ProjectCtx, out: &mut Vec<Hit>) {
    re!(LOGIN_ROUTE, r#"\.(?:post)\(\s*['"`][^'"`]*/(?:login|signin|sign-in|auth/login|forgot-password|reset-password|otp|verify-otp)['"`]"#);
    re!(APP_CREATE, r"(?:const|let|var)\s+(\w+)\s*=\s*(?:express|fastify)\s*\(");
    for p in ctx.projects.iter().filter(|p| p.has(Stack::Express) || p.has(Stack::Fastify)) {
        let mine: Vec<&SourceFile> = files
            .iter()
            .filter(|f| is_js(&f.ext()) && crate::detect::project_for(&ctx.projects, &f.rel).is_some_and(|q| q.root == p.root))
            .collect();
        let rate_limited = ["express-rate-limit", "rate-limiter-flexible", "@fastify/rate-limit", "express-slow-down", "express-brute", "@upstash/ratelimit"]
            .iter()
            .any(|d| p.has_dep(d));
        if !rate_limited {
            for f in &mine {
                if let Some((i, l)) = f.content.lines().enumerate().find(|(_, l)| LOGIN_ROUTE.is_match(l)) {
                    out.push(hit("EXP-NO-RATE-LIMIT-LOGIN", f, i, l));
                    break;
                }
            }
        }
        if p.has(Stack::Express) && !p.has_dep("helmet") && !p.has(Stack::NestJs) {
            if let Some((f, i, l)) = mine.iter().find_map(|f| f.content.lines().enumerate().find(|(_, l)| APP_CREATE.is_match(l)).map(|(i, l)| (*f, i, l))) {
                out.push(hit("EXP-NO-HELMET", f, i, l));
            }
        }
    }
}
