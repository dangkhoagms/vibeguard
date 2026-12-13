//! Laravel (nhóm A).

use super::{hit, re};
use crate::detect::Stack;
use crate::rules::util::{is_comment, user_input_near_in};
use crate::rules::{FileCtx, ProjectCtx};
use crate::ruledb::Hit;
use crate::walk::SourceFile;

fn env_is_production(content: &str) -> bool {
    content.lines().any(|l| {
        let l = l.trim();
        l.starts_with("APP_ENV=") && matches!(l[8..].trim_matches(['"', '\'']), "production" | "prod")
    })
}

pub fn check(f: &SourceFile, fc: &FileCtx, out: &mut Vec<Hit>) {
    let local = fc.local(&f.rel);
    let name = f.name();

    if f.is_env_file() {
        let committed = fc.ctx.committed_env.contains(&f.rel);
        let prod = env_is_production(&f.content) || name.contains("prod");
        for (i, l) in f.content.lines().enumerate() {
            let t = l.trim();
            if prod && t.starts_with("APP_DEBUG=") && t[10..].trim_matches(['"', '\'']).eq_ignore_ascii_case("true") {
                out.push(hit("LARA-DEBUG-PROD", f, i, l));
            }
            if committed && t.starts_with("APP_KEY=base64:") && t.len() > 30 {
                out.push(Hit::new("LARA-APP-KEY", &f.rel, Some(i as u32 + 1), format!("APP_KEY={}", crate::finding::mask_secret(&t[8..]))));
            }
        }
        if local.starts_with("public/") {
            out.push(Hit::new("LARA-ENV-IN-PUBLIC", &f.rel, None, local.to_string()));
        }
        return;
    }
    if local == "config/app.php" {
        re!(DEBUG_TRUE, r"'debug'\s*=>\s*true");
        for (i, l) in f.content.lines().enumerate() {
            if DEBUG_TRUE.is_match(l) {
                out.push(hit("LARA-DEBUG-PROD", f, i, l).note("debug bật cứng trong config/app.php, không theo APP_DEBUG"));
            }
        }
    }
    if f.ext() != "php" {
        return;
    }
    let lines: Vec<&str> = f.content.lines().collect();
    let sources = fc.input_sources();

    if name.ends_with(".blade.php") {
        re!(RAW, r"\{!!\s*(.*?)\s*!!\}");
        for (i, l) in lines.iter().enumerate() {
            for c in RAW.captures_iter(l) {
                let expr = c[1].trim();
                let safe = expr.starts_with("csrf_field") || expr.starts_with("method_field") || expr.contains("clean(") || expr.contains("Purifier") || expr.contains("->links(") || expr.starts_with("$__env") || expr.contains("json_encode") || expr.contains("Js::from") || expr.starts_with('\'') || expr.starts_with('"') || expr.starts_with("__(") || expr.starts_with("trans(") || expr.starts_with("config(") || expr.contains("svg(");
                if !safe {
                    out.push(hit("LARA-BLADE-RAW", f, i, l).medium().note(format!("in thô `{expr}`")));
                }
            }
        }
        return;
    }

    re!(RAW_SQL, r#"(?:DB::(?:select|statement|insert|update|delete|unprepared)|(?:->|::)(?:whereRaw|orWhereRaw|selectRaw|orderByRaw|havingRaw|groupByRaw)|DB::raw)\s*\(\s*(?:"[^"]*\$|(?:'[^']*'|"[^"]*")\s*\.\s*\$|\$\w+\s*\.|[^,)]*\.\s*\$request)"#);
    re!(GUARDED_EMPTY, r"protected\s+\$guarded\s*=\s*\[\s*\]");
    re!(ALL_INPUT, r"::(?:create|forceCreate|insert|update)\(\s*\$request->all\(\)|->(?:fill|update|forceFill)\(\s*\$request->all\(\)|->(?:fill|update)\(\s*request\(\)->all\(\)|::create\(\s*request\(\)->all\(\)");
    let is_model = local.starts_with("app/Models/") || f.content.contains("extends Model") || f.content.contains("extends Authenticatable");
    for (i, l) in lines.iter().enumerate() {
        if is_comment(l, &f.ext()) {
            continue;
        }
        if RAW_SQL.is_match(l) {
            let h = hit("LARA-RAW-SQL", f, i, l);
            out.push(if user_input_near_in(&lines, i, 10, &sources) { h } else { h.medium() });
        }
        if is_model && GUARDED_EMPTY.is_match(l) {
            out.push(hit("LARA-MASS-ASSIGN", f, i, l).medium().note("$guarded = [] cho phép gán mọi cột (kể cả is_admin, role)"));
        }
        if ALL_INPUT.is_match(l) {
            out.push(hit("LARA-MASS-ASSIGN", f, i, l).medium().note("ghi thẳng $request->all() vào model; dùng $request->validated() hoặc ->only([...])"));
        }
    }

    if local == "routes/web.php" || local == "routes/api.php" {
        re!(WRITE_ROUTE, r#"Route::(?:post|put|patch|delete|resource|apiResource)\s*\(\s*['"]([^'"]+)['"]|Route::(?:get|any|match)\s*\(\s*['"](/?admin[^'"]*)['"]"#);
        re!(GROUP_AUTH, r#"middleware\(\s*\[?\s*['"](?:auth|auth:\w+|verified|can:)"#);
        re!(LOGIN_PATH, r"(?i)login|register|logout|password|forgot|reset|webhook|callback|verify|otp|sanctum/csrf");
        // Xấp xỉ: route nằm trong khối group có middleware auth nếu có dòng ->group( mở sau middleware('auth') phía trên mà chưa đóng.
        let mut depth_auth: Vec<i32> = Vec::new();
        let mut depth = 0i32;
        for (i, l) in lines.iter().enumerate() {
            let opens_auth_group = GROUP_AUTH.is_match(l) && (l.contains("->group(") || lines.get(i + 1).is_some_and(|n| n.contains("->group(")));
            if opens_auth_group {
                depth_auth.push(depth);
            }
            let protected = !depth_auth.is_empty() || GROUP_AUTH.is_match(l) || lines.get(i + 1).is_some_and(|n| n.trim_start().starts_with("->middleware") && GROUP_AUTH.is_match(n));
            if let Some(c) = WRITE_ROUTE.captures(l)
                && !protected
                && !LOGIN_PATH.is_match(c.get(1).or(c.get(2)).map(|m| m.as_str()).unwrap_or(""))
            {
                out.push(hit("LARA-ROUTE-NOAUTH", f, i, l).medium());
            }
            depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
            while depth_auth.last().is_some_and(|d| depth <= *d && l.contains('}')) {
                depth_auth.pop();
            }
        }
    }
}

pub fn check_project(files: &[SourceFile], ctx: &ProjectCtx, out: &mut Vec<Hit>) {
    for p in ctx.projects.iter().filter(|p| p.has(Stack::Laravel)) {
        let Some(cj) = files.iter().find(|f| f.rel == if p.root.is_empty() { "composer.json".to_string() } else { format!("{}/composer.json", p.root) }) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&cj.content) else { continue };
        let Some(req) = v.get("require").and_then(|r| r.as_object()) else { continue };
        for tool in ["barryvdh/laravel-debugbar", "laravel/telescope", "spatie/laravel-ignition", "facade/ignition"] {
            if req.contains_key(tool) {
                let (i, l) = cj.content.lines().enumerate().find(|(_, l)| l.contains(&format!("\"{tool}\""))).unwrap_or((0, ""));
                let telescope_gated = tool == "laravel/telescope"
                    && files.iter().any(|f| p.contains(&f.rel) && f.rel.ends_with("TelescopeServiceProvider.php") && f.content.contains("Gate::define('viewTelescope'"));
                if !telescope_gated {
                    out.push(hit("LARA-DEVTOOLS-PROD", cj, i, l).note(format!("{tool} nằm trong require (không phải require-dev)")));
                }
            }
        }
    }
}
