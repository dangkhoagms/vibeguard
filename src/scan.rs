//! Luồng quét mã nguồn (DESIGN.md mục 3, "Luồng quét").

use crate::config::Config;
use crate::finding::Finding;
use crate::i18n::Lang;
use crate::ruledb::Hit;
use crate::rules::{self, ProjectCtx};
use crate::walk::{self, SourceFile};
use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub lang: Lang,
    /// Chỉ quét phần đã `git add` (đọc nội dung từ index).
    pub staged: bool,
    /// Không gọi mạng (checksum WordPress chỉ lấy từ cache).
    pub offline: bool,
    /// Dump database WordPress (.sql) để đọc kèm (`--db`).
    pub db: Option<PathBuf>,
    /// Thư mục cache checksum WordPress (mặc định ~/.vibeguard/cache/wp).
    pub cache_dir: Option<PathBuf>,
}

#[derive(Debug, Default)]
pub struct ScanReport {
    pub target: String,
    pub findings: Vec<Finding>,
    pub ignored: Vec<(Finding, String)>,
    pub files_scanned: usize,
    pub skipped_large: usize,
    pub skipped_binary: usize,
    pub skipped_unsafe_zip: usize,
    pub rules_run: Vec<String>,
    pub rules_disabled: Vec<String>,
    pub config_fail_on: Option<crate::finding::Severity>,
    pub projects: Vec<crate::detect::Project>,
    /// Dòng thêm cho phần "Khám tổng quát" (checksum WordPress, dump database…).
    pub overview: Vec<String>,
}

/// Quét thư mục hoặc file zip.
pub fn scan_path(input: &Path, opts: &ScanOptions) -> Result<ScanReport> {
    if !input.exists() {
        bail!("không tìm thấy {}", input.display());
    }
    let is_zip = input.is_file() && input.extension().is_some_and(|e| e.eq_ignore_ascii_case("zip"));
    if is_zip {
        let tmp = tempfile::tempdir().context("không tạo được thư mục tạm")?;
        let stats = crate::extract::extract_zip(input, tmp.path())?;
        let mut rep = scan_dir(tmp.path(), opts)?;
        rep.target = input.display().to_string();
        rep.skipped_unsafe_zip = stats.skipped_unsafe;
        // tmp bị xoá khi ra khỏi phạm vi.
        return Ok(rep);
    }
    if input.is_file() {
        let root = input.parent().unwrap_or(Path::new("."));
        let rel = walk::rel_path(root, input);
        let content = walk::read_text(input).with_context(|| format!("{} là file nhị phân", input.display()))?;
        let cfg = Config::load(root)?;
        let files = vec![SourceFile::new(rel.clone(), content)];
        let mut rep = run_rules(&files, &[rel], Some(root), &cfg, opts, vec![]);
        rep.target = input.display().to_string();
        return Ok(rep);
    }
    let mut rep = scan_dir(input, opts)?;
    rep.target = input.display().to_string();
    Ok(rep)
}

fn scan_dir(root: &Path, opts: &ScanOptions) -> Result<ScanReport> {
    let cfg = Config::load(root)?;
    if opts.staged {
        return scan_staged(root, &cfg, opts);
    }
    let w = walk::walk(root, &|rel| cfg.is_excluded(rel));
    let files: Vec<SourceFile> = w
        .files
        .par_iter()
        .filter_map(|p| walk::read_text(p).map(|c| SourceFile::new(walk::rel_path(root, p), c)))
        .collect();
    let skipped_binary = w.skipped_binary + (w.files.len() - files.len());
    let extra = env_committed_hits(root, &files);
    let mut paths: Vec<String> = files.iter().map(|f| f.rel.clone()).collect();
    paths.extend(w.other.iter().map(|p| walk::rel_path(root, p)));
    paths.sort();
    let mut rep = run_rules(&files, &paths, Some(root), &cfg, opts, extra);
    rep.skipped_large = w.skipped_large;
    rep.skipped_binary = skipped_binary;
    Ok(rep)
}

fn git_root(dir: &Path) -> Option<PathBuf> {
    let out = Command::new("git").arg("-C").arg(dir).args(["rev-parse", "--show-toplevel"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()))
}

fn git_tracked(root: &Path) -> Vec<String> {
    let Ok(out) = Command::new("git").arg("-C").arg(root).args(["ls-files", "-z", "--full-name", "--", "."]).output() else {
        return vec![];
    };
    // --full-name trả đường dẫn từ gốc repo; đổi về tương đối với `root`.
    let prefix = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--show-prefix"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(|s| s.strip_prefix(prefix.as_str()).unwrap_or(s).to_string())
        .collect()
}

/// File chứa secret không được nằm trong git: .env* → SECRET-ENV-COMMITTED, wp-config.php → WP-CONFIG-COMMITTED.
fn committed_rule(name: &str) -> Option<&'static str> {
    if walk::is_env_name(name) {
        Some("SECRET-ENV-COMMITTED")
    } else if name == "wp-config.php" {
        Some("WP-CONFIG-COMMITTED")
    } else {
        None
    }
}

/// SECRET-ENV-COMMITTED: file .env bị git theo dõi, hoặc nằm trong repo mà .gitignore không che.
/// Không có git: chỉ báo khi có .gitignore mà không che .env (confidence Medium).
fn env_committed_hits(root: &Path, files: &[SourceFile]) -> Vec<Hit> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    if git_root(root).is_some() {
        for rel in git_tracked(root) {
            let name = rel.rsplit('/').next().unwrap_or(&rel);
            if let Some(rule) = committed_rule(name)
                && seen.insert(rel.clone())
            {
                out.push(Hit::new(rule, &rel, None, "").note("git đang theo dõi file này"));
            }
        }
        // Walker đã tôn trọng .gitignore: .env còn thấy được nghĩa là .gitignore không che.
        for f in files.iter() {
            if let Some(rule) = committed_rule(f.name())
                && seen.insert(f.rel.clone())
            {
                out.push(Hit::new(rule, &f.rel, None, "").note(".gitignore chưa che file này"));
            }
        }
    } else if root.join(".gitignore").is_file() {
        let mut b = ignore::gitignore::GitignoreBuilder::new(root);
        b.add(root.join(".gitignore"));
        if let Ok(gi) = b.build() {
            for f in files.iter() {
                if let Some(rule) = committed_rule(f.name())
                    && !gi.matched_path_or_any_parents(root.join(&f.rel), false).is_ignore()
                {
                    out.push(Hit::new(rule, &f.rel, None, "").medium().note(".gitignore chưa che file này"));
                }
            }
        }
    }
    out
}

fn scan_staged(root: &Path, cfg: &Config, opts: &ScanOptions) -> Result<ScanReport> {
    let groot = git_root(root).context("--staged cần chạy trong repo git")?;
    let out = Command::new("git")
        .arg("-C")
        .arg(&groot)
        .args(["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"])
        .output()?;
    let names: Vec<String> =
        String::from_utf8_lossy(&out.stdout).split('\0').filter(|s| !s.is_empty()).map(str::to_string).collect();
    let mut files = Vec::new();
    let mut extra = Vec::new();
    for n in names {
        if cfg.is_excluded(&n) {
            continue;
        }
        let name = n.rsplit('/').next().unwrap_or(&n);
        if walk::is_env_name(name) {
            extra.push(Hit::new("SECRET-ENV-COMMITTED", &n, None, "").note("file đang được git add"));
        }
        if name == "wp-config.php" {
            extra.push(Hit::new("WP-CONFIG-COMMITTED", &n, None, "").note("file đang được git add"));
        }
        let blob = Command::new("git").arg("-C").arg(&groot).args(["show", &format!(":{n}")]).output()?;
        if !blob.status.success() || blob.stdout.len() as u64 > walk::MAX_FILE_BYTES || blob.stdout[..blob.stdout.len().min(8192)].contains(&0) {
            continue;
        }
        files.push(SourceFile::new(n, String::from_utf8_lossy(&blob.stdout).into_owned()));
    }
    let paths: Vec<String> = files.iter().map(|f| f.rel.clone()).collect();
    let mut rep = run_rules(&files, &paths, None, cfg, opts, extra);
    rep.target = format!("{} (--staged)", groot.display());
    Ok(rep)
}

/// Chạy luật trên danh sách file đã đọc; dùng chung cho scan, hook và MCP.
/// `paths`: mọi đường dẫn thấy được (kể cả file nhị phân/quá lớn không đọc nội dung).
/// `root`: gốc thư mục trên đĩa, để tính checksum trên byte gốc.
pub fn run_rules(files: &[SourceFile], paths: &[String], root: Option<&Path>, cfg: &Config, opts: &ScanOptions, extra: Vec<Hit>) -> ScanReport {
    let mut ctx = ProjectCtx::from_files(files);
    ctx.committed_env = extra.iter().filter(|h| h.rule_id == "SECRET-ENV-COMMITTED").map(|h| h.file.clone()).collect();

    // WordPress: file khớp checksum gốc thì bỏ qua; file lõi chưa kiểm được thì chỉ chạy luật mã độc.
    let wp_opts = crate::wordpress::integrity::Options {
        offline: opts.offline,
        cache_dir: opts.cache_dir.clone().unwrap_or_else(crate::wordpress::integrity::default_cache_dir),
        root,
    };
    let integ = if opts.staged { Default::default() } else { crate::wordpress::integrity::check(files, &ctx.projects, paths, &wp_opts) };
    let for_rules: Vec<&SourceFile> = files.iter().filter(|f| !integ.verified.contains(&f.rel) && !integ.unverified_core.contains(&f.rel)).collect();

    let mut hits: Vec<Hit> = for_rules.par_iter().flat_map_iter(|f| rules::run_file(f, &ctx)).collect();
    let mal: Vec<Hit> = files
        .par_iter()
        .filter(|f| !integ.verified.contains(&f.rel))
        .flat_map_iter(|f| {
            let mut v = Vec::new();
            crate::wordpress::malware::check(f, &mut v);
            v
        })
        .collect();
    hits.extend(mal);
    let owned: Vec<SourceFile> = for_rules.iter().map(|f| (*f).clone()).collect();
    hits.extend(rules::run_project(&owned, &ctx));
    crate::wordpress::check_project(&owned, &ctx, &mut hits);
    crate::wordpress::check_paths(paths, files, &ctx, &mut hits);
    hits.extend(integ.hits);
    let mut overview = integ.overview;

    if let Some(db) = &opts.db {
        let label = db.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| db.display().to_string());
        match std::fs::read(db) {
            Ok(bytes) => {
                let sql = String::from_utf8_lossy(&bytes);
                // Đường dẫn plugin (slug/file.php) của site WordPress đang quét, nếu có.
                let plugin_paths: Option<Vec<String>> = ctx.projects.iter().find(|p| crate::wordpress::is_site(p, paths)).map(|p| {
                    paths
                        .iter()
                        .filter(|x| p.contains(x))
                        .filter_map(|x| p.local(x).strip_prefix("wp-content/plugins/").map(str::to_string))
                        .collect()
                });
                let (h, o) = crate::wordpress::dbdump::check(&label, &sql, plugin_paths.as_deref());
                hits.extend(h);
                overview.extend(o);
            }
            Err(e) => overview.push(format!("Không đọc được dump {label}: {e}")),
        }
    }

    hits.extend(extra);
    let hits = rules::apply_supersede(hits);
    let mut rep = finalize(hits, cfg, opts.lang, files.len());
    rep.projects = ctx.projects;
    rep.overview = overview;
    rep
}

pub fn finalize(hits: Vec<Hit>, cfg: &Config, lang: Lang, files_scanned: usize) -> ScanReport {
    let mut rep = ScanReport { files_scanned, config_fail_on: cfg.fail_on, ..Default::default() };
    // Trùng = cùng luật, cùng vị trí, cùng bằng chứng (hai lỗi khác nhau có thể cùng URL, không có số dòng).
    let mut seen: HashSet<(String, String, Option<u32>, String)> = HashSet::new();
    for h in hits {
        if cfg.is_disabled(h.rule_id) {
            continue;
        }
        if !seen.insert((h.rule_id.to_string(), h.file.clone(), h.line, h.snippet.clone())) {
            continue;
        }
        let f = h.into_finding(lang);
        match cfg.ignored(&f) {
            Some(reason) => {
                let r = reason.to_string();
                rep.ignored.push((f, r));
            }
            None => rep.findings.push(f),
        }
    }
    rep.findings.sort_by(|a, b| {
        b.severity.cmp(&a.severity).then_with(|| a.file.cmp(&b.file)).then_with(|| a.line.cmp(&b.line))
    });
    rep.rules_run = rules::RULE_IDS.iter().chain(crate::stacks::RULE_IDS).chain(crate::wordpress::RULE_IDS).filter(|r| !cfg.is_disabled(r)).map(|s| s.to_string()).collect();
    rep.rules_disabled = cfg.disable.clone();
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedupe_keeps_distinct_evidence() {
        let hits = vec![
            Hit::new("WEB-VERSION-DISCLOSURE", "https://a.vn/", None, "X-Powered-By: PHP/8.2.1"),
            Hit::new("WEB-VERSION-DISCLOSURE", "https://a.vn/", None, "<meta name=\"generator\" content=\"WordPress 6.1\">"),
            Hit::new("WEB-VERSION-DISCLOSURE", "https://a.vn/", None, "X-Powered-By: PHP/8.2.1"),
        ];
        let rep = finalize(hits, &Config::default(), Lang::Vi, 0);
        assert_eq!(rep.findings.len(), 2);
    }
}
