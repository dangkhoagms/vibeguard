//! FastAPI (nhóm A).

use super::{hit, re};
use crate::detect::Stack;
use crate::rules::util::is_comment;
use crate::rules::{FileCtx, ProjectCtx};
use crate::ruledb::Hit;
use crate::walk::SourceFile;

re!(AUTH_DEP, r"Depends\(\s*(?:get_current\w*|current_\w*|require_\w*|verify_\w*|auth\w*|oauth2_scheme|get_user\w*|check_\w*|is_admin\w*|api_key\w*)|Security\(|HTTPBearer|APIKeyHeader|OAuth2PasswordBearer");

pub fn check(f: &SourceFile, _fc: &FileCtx, out: &mut Vec<Hit>) {
    if f.ext() != "py" {
        return;
    }
    let lines: Vec<&str> = f.content.lines().collect();
    re!(WRITE_ROUTE, r#"^\s*@(\w+)\.(post|put|patch|delete)\(\s*['"]([^'"]*)['"]"#);
    re!(ROUTER_DEPS, r"(?:APIRouter|FastAPI|include_router)\([^)]*dependencies\s*=\s*\[[^\]]*(?:Depends|Security)");
    re!(PUBLIC_PATH, r"(?i)login|token|register|signup|webhook|callback|health|forgot|reset|verify|otp");
    re!(CORS_ALL, r#"allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]"#);
    re!(CORS_CREDS, r"allow_credentials\s*=\s*True");
    re!(RAW, r#"(?:execute|exec_driver_sql)\(\s*(?:text\(\s*)?(?:f['"]|['"][^'"]*['"]\s*(?:%\s*[^,(]|\.format|\+))|text\(\s*f['"]"#);

    let file_guarded = ROUTER_DEPS.is_match(&f.content);
    // Chỉ báo khi file có endpoint khác dùng auth (nghĩa là endpoint này bị quên).
    let file_uses_auth = AUTH_DEP.is_match(&f.content);
    for (i, l) in lines.iter().enumerate() {
        if is_comment(l, &f.ext()) {
            continue;
        }
        if let Some(c) = WRITE_ROUTE.captures(l)
            && !file_guarded
            && file_uses_auth
            && !PUBLIC_PATH.is_match(&c[3])
        {
            // Lấy chữ ký hàm ngay sau decorator (tới dấu `:` đóng chữ ký).
            let sig: String = lines[i..lines.len().min(i + 12)].join("\n");
            let sig = sig.split("):").next().unwrap_or(&sig);
            let decor_deps = l.contains("dependencies=") && AUTH_DEP.is_match(l);
            if !AUTH_DEP.is_match(sig) && !decor_deps {
                out.push(hit("FAPI-NOAUTH-WRITE", f, i, l).medium().note(format!("{} {}", c[2].to_uppercase(), &c[3])));
            }
        }
        if RAW.is_match(l) {
            out.push(hit("FAPI-RAW-SQL", f, i, l));
        }
    }
    if CORS_ALL.is_match(&f.content) && CORS_CREDS.is_match(&f.content)
        && let Some((i, l)) = lines.iter().enumerate().find(|(_, l)| CORS_ALL.is_match(l))
    {
        out.push(hit("FAPI-CORS-CREDS-ALL", f, i, l));
    }
}

pub fn check_project(files: &[SourceFile], ctx: &ProjectCtx, out: &mut Vec<Hit>) {
    re!(APP_NEW, r"=\s*FastAPI\(([^)]*)\)");
    for f in files.iter().filter(|f| f.ext() == "py" && crate::detect::project_for(&ctx.projects, &f.rel).is_some_and(|p| p.has(Stack::FastApi))) {
        for (i, l) in f.content.lines().enumerate() {
            if let Some(c) = APP_NEW.captures(l) {
                let args = &c[1];
                let docs_off = args.contains("docs_url=None") || args.contains("openapi_url=None") || args.contains("docs_url=") && (args.contains("if") || args.contains("settings") || args.contains("env"));
                if !docs_off {
                    out.push(hit("FAPI-DOCS-PROD", f, i, l).medium().note("/docs và /openapi.json mở mặc định"));
                }
            }
        }
    }
}
