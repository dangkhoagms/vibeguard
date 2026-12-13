//! Nhóm B: luật cơ bản cho Nuxt, SvelteKit, NestJS, Rails, Spring Boot, ASP.NET Core, Go, site tĩnh.

use super::{JS_AUTH, JS_WRITE, hit, re};
use crate::detect::Stack;
use crate::rules::secrets::find_keys;
use crate::rules::util::{is_comment, is_js};
use crate::rules::{FileCtx, ProjectCtx};
use crate::ruledb::Hit;
use crate::walk::SourceFile;

re!(SECRETISH, r"(?i)secret|private|service_?role|password|passwd|token|api_?key|database_url|db_url|stripe_sk|sk_live");

pub fn check(f: &SourceFile, fc: &FileCtx, out: &mut Vec<Hit>) {
    let ext = f.ext();
    let local = fc.local(&f.rel).to_string();
    let lines: Vec<&str> = f.content.lines().collect();

    if fc.has(Stack::Nuxt) {
        if f.name().starts_with("nuxt.config.") {
            // Khối public: { ... } trong runtimeConfig
            let mut in_public = false;
            let mut depth = 0i32;
            re!(KEY, r"^\s*(\w+)\s*:");
            for (i, l) in lines.iter().enumerate() {
                if l.trim_start().starts_with("public:") || l.trim_start().starts_with("public :") {
                    in_public = true;
                    depth = 0;
                }
                if in_public {
                    depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
                    if let Some(c) = KEY.captures(l)
                        && &c[1] != "public"
                        && SECRETISH.is_match(&c[1])
                    {
                        out.push(hit("NUXT-PUBLIC-SECRET", f, i, l));
                    }
                    if depth <= 0 && i > 0 && l.contains('}') {
                        in_public = false;
                    }
                }
            }
        }
        if f.is_env_file() {
            re!(NUXT_PUB, r"^NUXT_PUBLIC_(\w+)\s*=");
            for (i, l) in lines.iter().enumerate() {
                if let Some(c) = NUXT_PUB.captures(l)
                    && SECRETISH.is_match(&c[1])
                {
                    out.push(hit("NUXT-PUBLIC-SECRET", f, i, l.split('=').next().unwrap_or(l)));
                }
            }
        }
        if local.starts_with("server/api/") && is_js(&ext) {
            let n = f.name();
            let write_method = n.contains(".post.") || n.contains(".put.") || n.contains(".patch.") || n.contains(".delete.") || !n.contains(".get.");
            if write_method && JS_WRITE.is_match(&f.content) && !JS_AUTH.is_match(&f.content) && !local.contains("/auth/") {
                let (i, l) = lines.iter().enumerate().find(|(_, l)| l.contains("defineEventHandler")).map(|(i, l)| (i, *l)).unwrap_or((0, ""));
                out.push(hit("NUXT-SERVER-NOAUTH", f, i, l).medium());
            }
        }
    }

    if fc.has(Stack::SvelteKit) {
        re!(PUB_IMPORT, r"\$env/(?:static|dynamic)/public");
        re!(PUB_NAME, r"\bPUBLIC_(\w+)");
        if is_js(&ext) || ext == "svelte" {
            if PUB_IMPORT.is_match(&f.content) {
                for (i, l) in lines.iter().enumerate() {
                    if l.contains("import") && PUB_NAME.captures_iter(l).any(|c| SECRETISH.is_match(&c[1])) {
                        out.push(hit("SVK-PUBLIC-ENV-SECRET", f, i, l));
                    }
                }
            }
            let n = f.name();
            if (n.starts_with("+server.") || n.starts_with("+page.server.")) && JS_WRITE.is_match(&f.content) && !JS_AUTH.is_match(&f.content) {
                let target = if n.starts_with("+server.") { r"export\s+(?:async\s+)?(?:const|function)\s+(?:POST|PUT|PATCH|DELETE)\b" } else { r"export\s+const\s+actions\b" };
                let re = regex::Regex::new(target).unwrap();
                if let Some((i, l)) = lines.iter().enumerate().find(|(_, l)| re.is_match(l)) {
                    out.push(hit("SVK-ENDPOINT-NOAUTH", f, i, l).medium());
                }
            }
        }
        if f.is_env_file() {
            re!(SVK_ENV, r"^PUBLIC_(\w+)\s*=");
            for (i, l) in lines.iter().enumerate() {
                if let Some(c) = SVK_ENV.captures(l)
                    && SECRETISH.is_match(&c[1])
                {
                    out.push(hit("SVK-PUBLIC-ENV-SECRET", f, i, l.split('=').next().unwrap_or(l)));
                }
            }
        }
    }

    if fc.has(Stack::NestJs) && ext == "ts" {
        re!(VPIPE, r"new\s+ValidationPipe\(\s*(\{[^)]*\})?\s*\)");
        for (i, l) in lines.iter().enumerate() {
            if let Some(c) = VPIPE.captures(l) {
                let opts = c.get(1).map(|m| m.as_str()).unwrap_or("");
                if !opts.contains("whitelist: true") && !opts.contains("whitelist:true") {
                    out.push(hit("NEST-VALIDATION-WHITELIST", f, i, l));
                }
            }
        }
    }

    if fc.has(Stack::Rails) {
        if local == "config/master.key" || local.starts_with("config/credentials/") && local.ends_with(".key") {
            // walk đã bỏ file bị .gitignore, nên thấy được tức là file nằm trong mã nguồn.
            out.push(Hit::new("RAILS-MASTER-KEY", &f.rel, None, crate::finding::mask_secret(f.content.trim())));
        }
        if local == "config/secrets.yml" {
            re!(SKB, r#"secret_key_base:\s*['"]?([0-9a-f]{32,})"#);
            for (i, l) in lines.iter().enumerate() {
                if let Some(c) = SKB.captures(l) {
                    out.push(Hit::new("RAILS-MASTER-KEY", &f.rel, Some(i as u32 + 1), format!("secret_key_base: {}", crate::finding::mask_secret(&c[1]))));
                }
            }
        }
        if ext == "rb" || ext == "erb" {
            re!(PERMIT_ALL, r"\.permit!|params\.to_unsafe_h");
            re!(RAW_SQL, r#"\.(?:where|order|find_by_sql|select|group|having|joins|pluck|exists\?)\(\s*"[^"]*#\{|\.(?:where|order|find_by_sql)\(\s*['"][^'"]*['"]\s*\+|connection\.execute\(\s*"[^"]*#\{"#);
            re!(HTML_SAFE, r"\.html_safe\b|\braw\s*\(|<%==");
            for (i, l) in lines.iter().enumerate() {
                if is_comment(l, &f.ext()) || l.trim_start().starts_with('#') {
                    continue;
                }
                if PERMIT_ALL.is_match(l) {
                    out.push(hit("RAILS-PERMIT-ALL", f, i, l));
                }
                if RAW_SQL.is_match(l) {
                    out.push(hit("RAILS-RAW-SQL", f, i, l));
                }
                if HTML_SAFE.is_match(l) && !l.contains("\".html_safe") && !l.contains("'.html_safe") {
                    out.push(hit("RAILS-HTML-SAFE", f, i, l).medium());
                }
            }
        }
    }

    if fc.has(Stack::SpringBoot) {
        let n = f.name();
        if n.starts_with("application") && (ext == "properties" || ext == "yml" || ext == "yaml") {
            let prod = !(n.contains("-dev") || n.contains("-local") || n.contains("-test"));
            re!(ACT, r#"(?:management\.endpoints\.web\.exposure\.include|include)\s*[:=]\s*['"]?\*"#);
            re!(H2, r"(?:spring\.h2\.console\.enabled|^\s*enabled)\s*[:=]\s*true");
            for (i, l) in lines.iter().enumerate() {
                if prod && ACT.is_match(l) {
                    out.push(hit("SPRING-ACTUATOR-OPEN", f, i, l));
                }
                if prod && H2.is_match(l) && (l.contains("h2") || lines[i.saturating_sub(2)..i].iter().any(|x| x.contains("console")) && f.content.contains("h2:")) {
                    out.push(hit("SPRING-H2-CONSOLE", f, i, l));
                }
            }
        }
        if ext == "java" || ext == "kt" {
            re!(NATIVE, r#"(?:createNativeQuery|createQuery|jdbcTemplate\.(?:query|queryForObject|queryForList|update|execute)|\.executeQuery|\.execute)\(\s*"[^"]*"\s*\+|@Query\([^)]*nativeQuery\s*=\s*true[^)]*"\s*\+"#);
            re!(CSRF_OFF, r"csrf\(\s*\)\s*\.disable\(\)|csrf\(\s*(?:AbstractHttpConfigurer::disable|csrf\s*->\s*csrf\.disable\(\)|\{\s*it\.disable\(\)\s*\})\s*\)");
            let stateless = f.content.contains("SessionCreationPolicy.STATELESS") || f.content.contains("oauth2ResourceServer");
            for (i, l) in lines.iter().enumerate() {
                if NATIVE.is_match(l) {
                    out.push(hit("SPRING-NATIVE-QUERY", f, i, l));
                }
                if CSRF_OFF.is_match(l) {
                    let h = hit("SPRING-CSRF-OFF", f, i, l);
                    out.push(if stateless { h.medium().note("API stateless (JWT): tắt CSRF thường ổn nếu không dùng cookie phiên") } else { h });
                }
            }
        }
    }

    if fc.has(Stack::AspNetCore) {
        if ext == "cs" {
            re!(DEV_EXC, r"app\.UseDeveloperExceptionPage\(\)");
            re!(RAW, r#"(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlQueryRaw)\(\s*(?:\$"|"[^"]*"\s*\+)|new\s+SqlCommand\(\s*(?:\$"|"[^"]*"\s*\+)"#);
            for (i, l) in lines.iter().enumerate() {
                if DEV_EXC.is_match(l) {
                    let guarded = lines[i.saturating_sub(3)..i].iter().any(|x| x.contains("IsDevelopment()"));
                    if !guarded {
                        out.push(hit("ASPNET-DEV-EXCEPTION", f, i, l));
                    }
                }
                if RAW.is_match(l) {
                    out.push(hit("ASPNET-RAW-SQL", f, i, l));
                }
            }
        }
        let n = f.name();
        if n.starts_with("appsettings") && ext == "json" && !n.contains("Development") {
            re!(CONN, r#"(?i)"[^"]*"\s*:\s*"[^"]*(?:Password|Pwd)\s*=\s*([^;"]+)"#);
            for (i, l) in lines.iter().enumerate() {
                if let Some(c) = CONN.captures(l) {
                    let pw = c[1].trim();
                    if !pw.is_empty() && !pw.starts_with('$') && !pw.starts_with('{') && !pw.starts_with('<') {
                        out.push(Hit::new("ASPNET-CONNSTR-COMMITTED", &f.rel, Some(i as u32 + 1), l.replace(pw, &crate::finding::mask_secret(pw)).trim().to_string()));
                    }
                }
            }
        }
    }

    if fc.has(Stack::Go) && ext == "go" {
        re!(SPRINTF_SQL, r#"(?i)fmt\.Sprintf\(\s*"[^"]*(?:select|insert|update|delete|where)[^"]*%[sv]"#);
        re!(EXEC_CONCAT, r#"\.(?:Query|QueryRow|Exec|QueryContext|ExecContext|Raw)\(\s*(?:ctx,\s*)?"[^"]*"\s*\+"#);
        re!(GIN_DEBUG, r"gin\.SetMode\(\s*gin\.DebugMode\s*\)");
        re!(TLS_SKIP, r"InsecureSkipVerify\s*:\s*true");
        for (i, l) in lines.iter().enumerate() {
            if is_comment(l, &f.ext()) {
                continue;
            }
            if SPRINTF_SQL.is_match(l) || EXEC_CONCAT.is_match(l) {
                out.push(hit("GO-SQL-SPRINTF", f, i, l));
            }
            if GIN_DEBUG.is_match(l) {
                out.push(hit("GO-GIN-DEBUG", f, i, l));
            }
            if TLS_SKIP.is_match(l) {
                out.push(hit("GO-TLS-SKIP", f, i, l));
            }
        }
    }

    if fc.has(Stack::Static) && (ext == "js" || ext == "html" || ext == "mjs") {
        for (i, l) in lines.iter().enumerate() {
            if let Some(k) = find_keys(l).into_iter().find(|k| !k.medium) {
                out.push(Hit::new("STATIC-SECRET-IN-JS", &f.rel, Some(i as u32 + 1), crate::rules::secrets::mask_line(l, &k.value)).note(k.kind));
            }
        }
    }
}

pub fn check_project(files: &[SourceFile], ctx: &ProjectCtx, out: &mut Vec<Hit>) {
    // NEST-NO-GUARD: controller có route ghi mà không @UseGuards, và dự án không có guard toàn cục.
    re!(WRITE_DEC, r"@(?:Post|Put|Patch|Delete)\(");
    for p in ctx.projects.iter().filter(|p| p.has(Stack::NestJs)) {
        let global = files.iter().any(|f| p.contains(&f.rel) && (f.content.contains("APP_GUARD") || f.content.contains("useGlobalGuards")));
        if global {
            continue;
        }
        for f in files.iter().filter(|f| p.contains(&f.rel) && f.name().ends_with(".controller.ts")) {
            if f.content.contains("@UseGuards") || f.content.contains("@Public") {
                continue;
            }
            if let Some((i, l)) = f.content.lines().enumerate().find(|(_, l)| WRITE_DEC.is_match(l)) {
                out.push(hit("NEST-NO-GUARD", f, i, l).medium());
            }
        }
    }
    // Gin không bao giờ chuyển sang release mode.
    for p in ctx.projects.iter().filter(|p| p.has(Stack::Go) && p.deps.iter().any(|d| d.starts_with("github.com/gin-gonic/gin"))) {
        let mine = || files.iter().filter(|f| p.contains(&f.rel));
        let release = mine().any(|f| f.content.contains("gin.ReleaseMode") || f.content.contains("GIN_MODE"));
        let explicit_debug = out.iter().any(|h| h.rule_id == "GO-GIN-DEBUG" && p.contains(&h.file));
        if !release
            && !explicit_debug
            && let Some((f, i, l)) = mine().filter(|f| f.ext() == "go").find_map(|f| f.content.lines().enumerate().find(|(_, l)| l.contains("gin.Default()") || l.contains("gin.New()")).map(|(i, l)| (f, i, l)))
        {
            out.push(hit("GO-GIN-DEBUG", f, i, l).medium().note("không thấy gin.SetMode(gin.ReleaseMode) hay GIN_MODE"));
        }
    }
    // Site tĩnh không đặt header bảo mật nào trong cấu hình host.
    for p in ctx.projects.iter().filter(|p| p.has(Stack::Static)) {
        let cfgs: Vec<&SourceFile> = files
            .iter()
            .filter(|f| p.contains(&f.rel) && matches!(p.local(&f.rel), "vercel.json" | "netlify.toml" | "_headers" | "public/_headers" | "firebase.json" | "staticwebapp.config.json"))
            .collect();
        let any_header = cfgs.iter().any(|f| f.content.contains("Content-Security-Policy") || f.content.contains("X-Frame-Options") || f.content.contains("Strict-Transport-Security"));
        if !cfgs.is_empty() && !any_header {
            let f = cfgs[0];
            out.push(Hit::new("STATIC-NO-SEC-HEADERS", &f.rel, None, p.local(&f.rel).to_string()).medium());
        }
    }
}
