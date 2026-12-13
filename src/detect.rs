//! Nhận diện nền tảng và phiên bản theo từng thư mục con (DESIGN.md mục 4.7).
//! Phiên bản lấy từ lockfile trước, file khai báo sau.

use crate::walk::SourceFile;
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stack {
    NextJs,
    ReactSpa,
    VueSpa,
    Nuxt,
    SvelteKit,
    Express,
    Fastify,
    NestJs,
    Laravel,
    PhpPlain,
    WordPress,
    Django,
    Flask,
    FastApi,
    Rails,
    SpringBoot,
    AspNetCore,
    Go,
    Supabase,
    Firebase,
    Static,
}

impl Stack {
    pub fn name(self) -> &'static str {
        match self {
            Stack::NextJs => "Next.js",
            Stack::ReactSpa => "React SPA",
            Stack::VueSpa => "Vue (Vite)",
            Stack::Nuxt => "Nuxt",
            Stack::SvelteKit => "SvelteKit",
            Stack::Express => "Express",
            Stack::Fastify => "Fastify",
            Stack::NestJs => "NestJS",
            Stack::Laravel => "Laravel",
            Stack::PhpPlain => "PHP thuần",
            Stack::WordPress => "WordPress",
            Stack::Django => "Django",
            Stack::Flask => "Flask",
            Stack::FastApi => "FastAPI",
            Stack::Rails => "Ruby on Rails",
            Stack::SpringBoot => "Spring Boot",
            Stack::AspNetCore => "ASP.NET Core",
            Stack::Go => "Go",
            Stack::Supabase => "Supabase",
            Stack::Firebase => "Firebase",
            Stack::Static => "Site tĩnh",
        }
    }

    /// Khoá dùng trong rules.toml (`fix_vi_by_stack`).
    pub fn key(self) -> &'static str {
        match self {
            Stack::NextJs => "nextjs",
            Stack::ReactSpa | Stack::VueSpa => "spa",
            Stack::Nuxt => "nuxt",
            Stack::SvelteKit => "sveltekit",
            Stack::Express | Stack::Fastify => "express",
            Stack::NestJs => "nestjs",
            Stack::Laravel => "laravel",
            Stack::PhpPlain => "php",
            Stack::WordPress => "wordpress",
            Stack::Django => "django",
            Stack::Flask => "flask",
            Stack::FastApi => "fastapi",
            Stack::Rails => "rails",
            Stack::SpringBoot => "spring",
            Stack::AspNetCore => "aspnet",
            Stack::Go => "go",
            Stack::Supabase => "supabase",
            Stack::Firebase => "firebase",
            Stack::Static => "static",
        }
    }

    /// File có đuôi `ext` có thuộc ngôn ngữ của nền tảng này không (để chọn đúng cách sửa).
    pub fn speaks(self, ext: &str) -> bool {
        let js = matches!(ext, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "vue" | "svelte");
        match self {
            Stack::NextJs | Stack::ReactSpa | Stack::VueSpa | Stack::Nuxt | Stack::SvelteKit | Stack::Express | Stack::Fastify | Stack::NestJs => js || ext == "env" || ext.is_empty(),
            Stack::Laravel | Stack::PhpPlain | Stack::WordPress => ext == "php" || ext == "env" || ext.is_empty(),
            Stack::Django | Stack::Flask | Stack::FastApi => ext == "py" || ext == "html",
            Stack::Rails => matches!(ext, "rb" | "erb" | "yml"),
            Stack::SpringBoot => matches!(ext, "java" | "kt" | "properties" | "yml" | "yaml"),
            Stack::AspNetCore => matches!(ext, "cs" | "json"),
            Stack::Go => ext == "go",
            Stack::Static => js || ext == "html",
            Stack::Supabase | Stack::Firebase => false,
        }
    }

    /// Nền tảng chạy JavaScript ở trình duyệt.
    pub fn is_frontend(self) -> bool {
        matches!(self, Stack::NextJs | Stack::ReactSpa | Stack::VueSpa | Stack::Nuxt | Stack::SvelteKit | Stack::Static)
    }

    /// Nguồn input người dùng (nguồn L1) theo nền tảng.
    pub fn input_sources(self) -> &'static [&'static str] {
        match self {
            Stack::Express | Stack::Fastify | Stack::NestJs => &[
                "req.body", "req.query", "req.params", "req.headers", "req.cookies", "request.body", "request.query",
                "request.params", "@Body(", "@Query(", "@Param(",
            ],
            Stack::NextJs => &["request.json()", "req.json()", "searchParams", "params.", "formData.get(", "req.body", "req.query"],
            Stack::Laravel => &[
                "$request->input", "$request->all", "$request->get", "$request->query", "$request->post", "request(",
                "Input::", "$_GET", "$_POST", "$_REQUEST",
            ],
            Stack::PhpPlain | Stack::WordPress => &["$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES", "$_SERVER['HTTP_"],
            Stack::Django => &["request.GET", "request.POST", "request.body", "request.data", "request.FILES"],
            Stack::Flask | Stack::FastApi => &["request.args", "request.form", "request.json", "request.values", "request.get_json", "request.files"],
            Stack::Rails => &["params["],
            Stack::SpringBoot => &["@RequestParam", "@PathVariable", "@RequestBody", "getParameter("],
            Stack::AspNetCore => &["[FromQuery]", "[FromBody]", "[FromRoute]", "[FromForm]", "Request.Query", "Request.Form"],
            Stack::Go => &["c.Query(", "c.Param(", "c.PostForm(", "c.QueryParam(", "c.FormValue(", "r.URL.Query()", "r.FormValue(", "mux.Vars("],
            _ => &[],
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Detected {
    pub stack: Stack,
    pub version: Option<String>,
    /// Căn cứ nhận diện / nguồn phiên bản, ví dụ "composer.lock".
    pub evidence: String,
    /// Phiên bản lấy từ lockfile (chính xác) hay từ khoảng trong file khai báo.
    #[serde(skip)]
    pub exact: bool,
    /// File chứa phiên bản (để gắn lỗi DEP-MUST-PATCH).
    #[serde(skip)]
    pub version_file: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Project {
    /// Thư mục gốc tương đối ("" = gốc quét), không có dấu `/` cuối.
    pub root: String,
    pub stacks: Vec<Detected>,
    /// Tên gói phụ thuộc (npm, composer, pip, gem, go module…), viết thường.
    #[serde(skip)]
    pub deps: BTreeSet<String>,
}

impl Project {
    pub fn has(&self, s: Stack) -> bool {
        self.stacks.iter().any(|d| d.stack == s)
    }
    pub fn get(&self, s: Stack) -> Option<&Detected> {
        self.stacks.iter().find(|d| d.stack == s)
    }
    pub fn has_dep(&self, d: &str) -> bool {
        self.deps.contains(&d.to_ascii_lowercase())
    }
    pub fn contains(&self, rel: &str) -> bool {
        self.root.is_empty() || rel == self.root || rel.starts_with(&format!("{}/", self.root))
    }
    /// Đường dẫn của file tính từ gốc dự án con.
    pub fn local<'a>(&self, rel: &'a str) -> &'a str {
        if self.root.is_empty() { rel } else { rel.strip_prefix(&format!("{}/", self.root)).unwrap_or(rel) }
    }
    pub fn label(&self) -> String {
        let dir = if self.root.is_empty() { String::new() } else { format!(" (thư mục {}/)", self.root) };
        let parts: Vec<String> = self
            .stacks
            .iter()
            .map(|d| match &d.version {
                Some(v) => format!("{} {} — từ {}", d.stack.name(), v, d.evidence),
                None => format!("{} — {}", d.stack.name(), d.evidence),
            })
            .collect();
        format!("{}{}", parts.join("; "), dir)
    }
}

fn parent(rel: &str) -> &str {
    rel.rfind('/').map(|i| &rel[..i]).unwrap_or("")
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).unwrap());
    };
}

struct Ctx<'a> {
    by_path: BTreeMap<&'a str, &'a SourceFile>,
}

impl<'a> Ctx<'a> {
    fn get(&self, p: &str) -> Option<&'a SourceFile> {
        self.by_path.get(p).copied()
    }
}

/// Phiên bản gói npm từ lockfile trong thư mục (hoặc thư mục cha gần nhất), rồi tới package.json.
fn npm_version(c: &Ctx, dir: &str, pkg: &str, pkg_json: &serde_json::Value) -> (Option<String>, String, bool, Option<String>) {
    let mut d = Some(dir.to_string());
    while let Some(cur) = d {
        if let Some(f) = c.get(&join(&cur, "package-lock.json"))
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&f.content)
        {
            let ver = v
                .pointer(&format!("/packages/node_modules~1{}/version", pkg.replace('/', "~1")))
                .or_else(|| v.pointer(&format!("/dependencies/{}/version", pkg.replace('/', "~1"))))
                .and_then(|x| x.as_str());
            if let Some(ver) = ver {
                return (Some(ver.to_string()), f.rel.clone(), true, Some(f.rel.clone()));
            }
        }
        if let Some(f) = c.get(&join(&cur, "pnpm-lock.yaml")) {
            let re = Regex::new(&format!(r"(?m)^\s+'?{}'?:\s*\n\s+specifier:[^\n]*\n\s+version:\s*'?(\d+\.\d+\.\d+[^\s'(]*)", regex::escape(pkg))).unwrap();
            let re2 = Regex::new(&format!(r"(?m)^\s+/?'?{}@(\d+\.\d+\.\d+[^\s:'(]*)", regex::escape(pkg))).unwrap();
            if let Some(m) = re.captures(&f.content).or_else(|| re2.captures(&f.content)) {
                return (Some(m[1].to_string()), f.rel.clone(), true, Some(f.rel.clone()));
            }
        }
        if let Some(f) = c.get(&join(&cur, "yarn.lock")) {
            let re = Regex::new(&format!(r#"(?m)^"?{}@[^\n]*:\n\s+version:?\s+"?(\d+\.\d+\.\d+[^\s"]*)"#, regex::escape(pkg))).unwrap();
            if let Some(m) = re.captures(&f.content) {
                return (Some(m[1].to_string()), f.rel.clone(), true, Some(f.rel.clone()));
            }
        }
        if let Some(f) = c.get(&join(&cur, "bun.lock")) {
            let re = Regex::new(&format!(r#""{}":\s*\["{}@(\d+\.\d+\.\d+[^"]*)""#, regex::escape(pkg), regex::escape(pkg))).unwrap();
            if let Some(m) = re.captures(&f.content) {
                return (Some(m[1].to_string()), f.rel.clone(), true, Some(f.rel.clone()));
            }
        }
        d = if cur.is_empty() { None } else { Some(parent(&cur).to_string()) };
    }
    let range = ["dependencies", "devDependencies"]
        .iter()
        .find_map(|k| pkg_json.get(k).and_then(|o| o.get(pkg)).and_then(|v| v.as_str()));
    let pj = join(dir, "package.json");
    match range.and_then(min_version) {
        Some(v) => (Some(v), format!("{pj} (khoảng phiên bản)"), false, Some(pj)),
        None => (None, pj.clone(), false, None),
    }
}

/// Phiên bản nhỏ nhất của một khoảng `^15.5.0`, `~4.2`, `>=1.0.0`.
fn min_version(range: &str) -> Option<String> {
    re!(V, r"(\d+\.\d+(?:\.\d+)?)");
    V.captures(range).map(|c| c[1].to_string())
}

fn python_version(c: &Ctx, dir: &str, pkg: &str) -> (Option<String>, String) {
    let mut d = Some(dir.to_string());
    while let Some(cur) = d {
        for lock in ["poetry.lock", "uv.lock"] {
            if let Some(f) = c.get(&join(&cur, lock)) {
                let re = Regex::new(&format!(r#"(?mi)^name\s*=\s*"{}"\s*\nversion\s*=\s*"([^"]+)""#, regex::escape(pkg))).unwrap();
                if let Some(m) = re.captures(&f.content) {
                    return (Some(m[1].to_string()), f.rel.clone());
                }
            }
        }
        for req in ["requirements.txt", "requirements/base.txt", "requirements/prod.txt", "pyproject.toml", "Pipfile"] {
            if let Some(f) = c.get(&join(&cur, req)) {
                let re = Regex::new(&format!(r#"(?mi)^\s*"?{}\s*(?:\[[^\]]*\])?\s*(?:==|>=|~=|=\s*"[\^~>=]*)\s*([0-9][0-9.]*)"#, regex::escape(pkg))).unwrap();
                if let Some(m) = re.captures(&f.content) {
                    return (Some(m[1].trim_end_matches('.').to_string()), f.rel.clone());
                }
            }
        }
        d = if cur.is_empty() { None } else { Some(parent(&cur).to_string()) };
    }
    (None, String::new())
}

fn add(projects: &mut BTreeMap<String, Project>, root: &str, d: Detected) {
    let p = projects.entry(root.to_string()).or_insert_with(|| Project { root: root.to_string(), ..Default::default() });
    if let Some(existing) = p.stacks.iter_mut().find(|x| x.stack == d.stack) {
        if existing.version.is_none() && d.version.is_some() {
            *existing = d;
        }
        return;
    }
    p.stacks.push(d);
}

fn det(stack: Stack, version: Option<String>, evidence: impl Into<String>, exact: bool, version_file: Option<String>) -> Detected {
    Detected { stack, version, evidence: evidence.into(), exact, version_file }
}

/// Thư mục gốc dự án gần nhất (đã biết) chứa `rel`; nếu không có, thư mục cấp một chứa file
/// (để `legacy/` và `site/` trong cùng một repo không bị gộp làm một).
fn nearest_root(roots: &BTreeSet<String>, rel: &str) -> String {
    let mut d = parent(rel).to_string();
    loop {
        if roots.contains(&d) {
            return d;
        }
        if d.is_empty() {
            break;
        }
        d = parent(&d).to_string();
    }
    if roots.contains("") {
        return String::new();
    }
    match rel.find('/') {
        Some(i) => rel[..i].to_string(),
        None => String::new(),
    }
}

pub fn detect(files: &[SourceFile]) -> Vec<Project> {
    let c = Ctx { by_path: files.iter().map(|f| (f.rel.as_str(), f)).collect() };
    let mut projects: BTreeMap<String, Project> = BTreeMap::new();
    let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    re!(WP_VER, r#"\$wp_version\s*=\s*'([^']+)'"#);
    re!(PLUGIN_HDR, r"(?m)^[ \t/*#@]*(Plugin|Theme) Name:\s*(.+)$");
    re!(HDR_VERSION, r"(?m)^[ \t/*#@]*Version:\s*([0-9][^\s]*)");
    re!(GEM_RAILS, r#"(?m)^\s*gem\s+['"]rails['"]"#);
    re!(GEMLOCK_RAILS, r"(?m)^    rails \((\d[^)]*)\)");
    re!(SPRING_PARENT, r"(?s)<artifactId>spring-boot-starter-parent</artifactId>\s*<version>([^<]+)</version>");
    re!(SPRING_GRADLE, r#"org\.springframework\.boot['"]?\)?\s*version\s*['"]([^'"]+)['"]"#);
    re!(CSPROJ_TF, r"<TargetFramework>([^<]+)</TargetFramework>");
    re!(GO_DEP, r"(?m)^\s*(?:require\s+)?(github\.com/(?:gin-gonic/gin|labstack/echo(?:/v\d)?|gofiber/fiber(?:/v\d)?))\s+v([0-9][^\s]*)");

    for f in files {
        let dir = parent(&f.rel);
        let name = f.name();
        match name {
            "package.json" => {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&f.content) else { continue };
                let mut ds: BTreeSet<String> = BTreeSet::new();
                for k in ["dependencies", "devDependencies", "peerDependencies"] {
                    if let Some(o) = v.get(k).and_then(|o| o.as_object()) {
                        ds.extend(o.keys().map(|k| k.to_ascii_lowercase()));
                    }
                }
                let has = |d: &str| ds.contains(d);
                let mut found = |stack: Stack, pkg: &str| {
                    let (ver, ev, exact, vf) = npm_version(&c, dir, pkg, &v);
                    add(&mut projects, dir, det(stack, ver, ev, exact, vf));
                };
                if has("next") {
                    found(Stack::NextJs, "next");
                } else if has("nuxt") {
                    found(Stack::Nuxt, "nuxt");
                } else if has("@sveltejs/kit") {
                    found(Stack::SvelteKit, "@sveltejs/kit");
                } else if has("react-scripts") {
                    found(Stack::ReactSpa, "react-scripts");
                } else if has("vite") && has("react") {
                    found(Stack::ReactSpa, "react");
                } else if has("vite") && has("vue") {
                    found(Stack::VueSpa, "vue");
                }
                if has("@nestjs/core") {
                    found(Stack::NestJs, "@nestjs/core");
                }
                if has("express") {
                    found(Stack::Express, "express");
                }
                if has("fastify") {
                    found(Stack::Fastify, "fastify");
                }
                if has("@supabase/supabase-js") || has("@supabase/ssr") {
                    found(Stack::Supabase, "@supabase/supabase-js");
                }
                if has("firebase") || has("firebase-admin") {
                    found(Stack::Firebase, if has("firebase") { "firebase" } else { "firebase-admin" });
                }
                deps.entry(dir.to_string()).or_default().extend(ds);
            }
            "composer.json" => {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&f.content) else { continue };
                let mut ds = BTreeSet::new();
                for k in ["require", "require-dev"] {
                    if let Some(o) = v.get(k).and_then(|o| o.as_object()) {
                        ds.extend(o.keys().map(|k| k.to_ascii_lowercase()));
                    }
                }
                if ds.contains("laravel/framework") {
                    let lock = c.get(&join(dir, "composer.lock")).and_then(|l| {
                        let lv: serde_json::Value = serde_json::from_str(&l.content).ok()?;
                        let ver = lv.get("packages")?.as_array()?.iter().find(|p| p.get("name").and_then(|n| n.as_str()) == Some("laravel/framework"))?.get("version")?.as_str()?.trim_start_matches('v').to_string();
                        Some((ver, l.rel.clone()))
                    });
                    let d = match lock {
                        Some((ver, file)) => det(Stack::Laravel, Some(ver), file.clone(), true, Some(file)),
                        None => {
                            let r = v.pointer("/require/laravel~1framework").and_then(|x| x.as_str()).and_then(min_version);
                            det(Stack::Laravel, r, format!("{} (khoảng phiên bản)", f.rel), false, Some(f.rel.clone()))
                        }
                    };
                    add(&mut projects, dir, d);
                }
                deps.entry(dir.to_string()).or_default().extend(ds);
            }
            "artisan" => add(&mut projects, dir, det(Stack::Laravel, None, "file artisan", false, None)),
            "wp-config.php" | "wp-config-sample.php" => {
                let vf = join(dir, "wp-includes/version.php");
                let ver = c.get(&vf).and_then(|v| WP_VER.captures(&v.content)).map(|m| m[1].to_string());
                let ev = if ver.is_some() { vf.clone() } else { f.rel.clone() };
                add(&mut projects, dir, det(Stack::WordPress, ver, ev, true, Some(vf)));
            }
            "version.php" if f.rel.ends_with("wp-includes/version.php") => {
                let root = parent(dir);
                let ver = WP_VER.captures(&f.content).map(|m| m[1].to_string());
                add(&mut projects, root, det(Stack::WordPress, ver, f.rel.clone(), true, Some(f.rel.clone())));
            }
            "manage.py" if f.content.contains("django") || f.content.contains("DJANGO_SETTINGS_MODULE") => {
                let (ver, ev) = python_version(&c, dir, "django");
                let ev = if ev.is_empty() { f.rel.clone() } else { ev };
                add(&mut projects, dir, det(Stack::Django, ver, ev.clone(), true, Some(ev)));
            }
            "Gemfile" if GEM_RAILS.is_match(&f.content) => {
                let lockf = join(dir, "Gemfile.lock");
                let ver = c.get(&lockf).and_then(|l| GEMLOCK_RAILS.captures(&l.content)).map(|m| m[1].to_string());
                let ev = if ver.is_some() { lockf } else { f.rel.clone() };
                add(&mut projects, dir, det(Stack::Rails, ver, ev.clone(), true, Some(ev)));
            }
            "pom.xml" if f.content.contains("spring-boot") => {
                let ver = SPRING_PARENT.captures(&f.content).map(|m| m[1].trim().to_string());
                add(&mut projects, dir, det(Stack::SpringBoot, ver, f.rel.clone(), true, Some(f.rel.clone())));
            }
            "build.gradle" | "build.gradle.kts" if f.content.contains("org.springframework.boot") => {
                let ver = SPRING_GRADLE.captures(&f.content).map(|m| m[1].to_string());
                add(&mut projects, dir, det(Stack::SpringBoot, ver, f.rel.clone(), true, Some(f.rel.clone())));
            }
            "go.mod" => {
                let m = GO_DEP.captures(&f.content);
                let ver = m.as_ref().map(|m| format!("{} {}", m[1].rsplit('/').next().unwrap_or(""), &m[2]));
                let ev = match &m {
                    Some(m) => format!("{} ({})", f.rel, &m[1]),
                    None => f.rel.clone(),
                };
                add(&mut projects, dir, det(Stack::Go, ver, ev, true, None));
                let mut ds = BTreeSet::new();
                for l in f.content.lines() {
                    if let Some(p) = l.split_whitespace().find(|w| w.contains('/')) {
                        ds.insert(p.to_ascii_lowercase());
                    }
                }
                deps.entry(dir.to_string()).or_default().extend(ds);
            }
            "firebase.json" => add(&mut projects, dir, det(Stack::Firebase, None, f.rel.clone(), false, None)),
            _ => {}
        }
        if name.ends_with(".csproj") && (f.content.contains("Microsoft.NET.Sdk.Web") || f.content.contains("Microsoft.AspNetCore")) {
            let ver = CSPROJ_TF.captures(&f.content).map(|m| m[1].to_string());
            add(&mut projects, dir, det(Stack::AspNetCore, ver, f.rel.clone(), true, None));
        }
        if (name == "settings.py" || f.rel.contains("/settings/") && f.ext() == "py") && f.content.contains("INSTALLED_APPS") {
            // settings.py nằm trong gói con của dự án: gốc là thư mục cha của gói (chỗ manage.py).
            let root = if f.rel.contains("/settings/") { parent(parent(dir)) } else { parent(dir) };
            let (ver, ev) = python_version(&c, root, "django");
            let ev = if ev.is_empty() { f.rel.clone() } else { ev };
            add(&mut projects, root, det(Stack::Django, ver, ev.clone(), true, Some(ev)));
        }
        if (f.ext() == "php" || name == "style.css")
            && let Some(m) = PLUGIN_HDR.captures(&f.content[..f.content.len().min(4096)])
        {
            let ver = HDR_VERSION.captures(&f.content[..f.content.len().min(4096)]).map(|v| v[1].to_string());
            let kind = if &m[1] == "Plugin" { "plugin" } else { "theme" };
            // Plugin/theme nằm trong một site (wp-content/…) thuộc về site đó, không thành dự án riêng,
            // và phiên bản của plugin không được ghi đè phiên bản WordPress.
            match f.rel.find("wp-content/") {
                Some(i) => {
                    let root = if i == 0 { "" } else { &f.rel[..i - 1] };
                    add(&mut projects, root, det(Stack::WordPress, None, "wp-content/", false, None));
                }
                None => add(&mut projects, dir, det(Stack::WordPress, ver, format!("{kind} {} ({})", m[2].trim(), f.rel), true, Some(f.rel.clone()))),
            }
        }
        if name == "supabase" || f.rel.starts_with("supabase/") || f.rel.contains("/supabase/migrations/") || f.rel.contains("/supabase/config.toml") {
            let root = match f.rel.find("supabase/") {
                Some(0) => "",
                Some(i) => &f.rel[..i - 1],
                None => dir,
            };
            add(&mut projects, root, det(Stack::Supabase, None, "thư mục supabase/", false, None));
        }
        if matches!(name, "firestore.rules" | "storage.rules" | "database.rules.json") {
            add(&mut projects, dir, det(Stack::Firebase, None, f.rel.clone(), false, None));
        }
    }

    // Python Flask / FastAPI theo import; PHP thuần theo $_GET/$_POST; gắn vào gốc dự án gần nhất.
    let mut roots: BTreeSet<String> = projects.keys().cloned().collect();
    for f in files {
        let dir = parent(&f.rel);
        for marker in ["requirements.txt", "pyproject.toml", "Pipfile"] {
            if f.name() == marker {
                roots.insert(dir.to_string());
            }
        }
    }
    for f in files {
        if f.ext() == "py" {
            let flask = f.content.contains("from flask import") || f.content.contains("import flask");
            let fastapi = f.content.contains("from fastapi import") || f.content.contains("import fastapi");
            if flask || fastapi {
                let root = nearest_root(&roots, &f.rel);
                let (stack, pkg) = if fastapi { (Stack::FastApi, "fastapi") } else { (Stack::Flask, "flask") };
                let (ver, ev) = python_version(&c, &root, pkg);
                let ev = if ev.is_empty() { format!("import trong {}", f.rel) } else { ev };
                add(&mut projects, &root, det(stack, ver, ev.clone(), true, Some(ev)));
                roots.insert(root);
            }
        }
    }
    re!(PHP_INPUT, r"\$_(?:GET|POST|REQUEST)\b");
    for f in files {
        if f.ext() == "php" && PHP_INPUT.is_match(&f.content) {
            let root = nearest_root(&roots, &f.rel);
            let owner = projects.get(&root);
            let framework = owner.is_some_and(|p| p.has(Stack::Laravel) || p.has(Stack::WordPress))
                || projects.values().any(|p| p.contains(&f.rel) && (p.has(Stack::Laravel) || p.has(Stack::WordPress)));
            if !framework {
                add(&mut projects, &root, det(Stack::PhpPlain, None, format!("file .php đọc $_GET/$_POST ({})", f.rel), false, None));
                roots.insert(root);
            }
        }
    }

    // Site tĩnh: có cấu hình host tĩnh hoặc index.html, và gốc đó không có nền tảng nào khác.
    for f in files {
        let dir = parent(&f.rel);
        let is_static_marker = matches!(f.name(), "vercel.json" | "netlify.toml" | "_headers") || (f.name() == "index.html" && dir.is_empty());
        if is_static_marker {
            let owned = projects.values().any(|p| p.contains(&f.rel) && p.stacks.iter().any(|d| d.stack != Stack::Supabase && d.stack != Stack::Firebase));
            let has_pkg_framework = c.get(&join(dir, "package.json")).is_some();
            if !owned && !has_pkg_framework {
                add(&mut projects, dir, det(Stack::Static, None, f.rel.clone(), false, None));
            }
        }
    }

    for (root, ds) in deps {
        if let Some(p) = projects.get_mut(&root) {
            p.deps = ds;
        }
    }
    projects.into_values().filter(|p| !p.stacks.is_empty()).collect()
}

/// Dự án con chứa file (gốc sâu nhất).
pub fn project_for<'a>(projects: &'a [Project], rel: &str) -> Option<&'a Project> {
    projects.iter().filter(|p| p.contains(rel)).max_by_key(|p| p.root.len())
}

/// Mọi nền tảng áp cho file: của dự án con sâu nhất, cộng Supabase/Firebase của dự án cha.
pub fn stacks_for(projects: &[Project], rel: &str) -> Vec<Stack> {
    let mut v: Vec<Stack> = project_for(projects, rel).map(|p| p.stacks.iter().map(|d| d.stack).collect()).unwrap_or_default();
    for p in projects.iter().filter(|p| p.contains(rel)) {
        for d in &p.stacks {
            if matches!(d.stack, Stack::Supabase | Stack::Firebase) && !v.contains(&d.stack) {
                v.push(d.stack);
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(r: &str, c: &str) -> SourceFile {
        SourceFile::new(r, c)
    }

    #[test]
    fn monorepo() {
        let files = vec![
            f("package.json", r#"{"private":true,"devDependencies":{"turbo":"2"}}"#),
            f("apps/web/package.json", r#"{"dependencies":{"next":"^15.5.0","react":"19"}}"#),
            f("apps/web/package-lock.json", r#"{"packages":{"node_modules/next":{"version":"15.5.3"}}}"#),
            f("backend/composer.json", r#"{"require":{"laravel/framework":"^10.10"}}"#),
            f("backend/composer.lock", r#"{"packages":[{"name":"laravel/framework","version":"v10.48.2"}]}"#),
            f("backend/artisan", "#!/usr/bin/env php"),
            f("api/manage.py", "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'api.settings')"),
            f("api/requirements.txt", "Django==4.2.11\npsycopg2==2.9"),
            f("api/api/settings.py", "INSTALLED_APPS = []"),
        ];
        let ps = detect(&files);
        let get = |root: &str| ps.iter().find(|p| p.root == root).unwrap();
        assert_eq!(get("apps/web").get(Stack::NextJs).unwrap().version.as_deref(), Some("15.5.3"));
        assert_eq!(get("backend").get(Stack::Laravel).unwrap().version.as_deref(), Some("10.48.2"));
        assert_eq!(get("api").get(Stack::Django).unwrap().version.as_deref(), Some("4.2.11"));
        assert_eq!(stacks_for(&ps, "apps/web/app/page.tsx"), vec![Stack::NextJs]);
        assert_eq!(stacks_for(&ps, "backend/app/Models/User.php"), vec![Stack::Laravel]);
        assert!(ps.iter().all(|p| p.root != ""), "gốc turbo không có nền tảng: {ps:?}");
    }

    #[test]
    fn python_php_static() {
        let files = vec![
            f("svc/requirements.txt", "flask==3.0.2\n"),
            f("svc/app/routes.py", "from flask import Flask"),
            f("legacy/index.php", "<?php echo $_GET['q'];"),
            f("site/netlify.toml", "[build]"),
            f("site/index.html", "<html>"),
        ];
        let ps = detect(&files);
        let fl = ps.iter().find(|p| p.has(Stack::Flask)).unwrap();
        assert_eq!(fl.root, "svc");
        assert_eq!(fl.get(Stack::Flask).unwrap().version.as_deref(), Some("3.0.2"));
        assert!(ps.iter().any(|p| p.has(Stack::PhpPlain)));
        assert!(ps.iter().any(|p| p.root == "site" && p.has(Stack::Static)));
    }

    #[test]
    fn wordpress_plugin() {
        let files = vec![f("my-plugin/my-plugin.php", "<?php\n/**\n * Plugin Name: My Booking\n * Version: 1.2.0\n */\n$x = $_POST['a'];")];
        let ps = detect(&files);
        assert_eq!(ps.len(), 1);
        assert_eq!(ps[0].get(Stack::WordPress).unwrap().version.as_deref(), Some("1.2.0"));
        assert!(!ps[0].has(Stack::PhpPlain));
    }
}
