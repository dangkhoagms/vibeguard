//! Báo cáo: terminal (có màu), Markdown, JSON (DESIGN.md mục 6).

use crate::finding::{Confidence, Finding, Severity, Verdict, score, verdict};
use crate::i18n::{Lang, T};
use serde::Serialize;

/// Dữ liệu chung để in báo cáo cho `scan` và `web`.
#[derive(Debug, Clone, Serialize)]
pub struct ReportData {
    pub tool_version: &'static str,
    pub kind: &'static str,
    pub title: String,
    pub target: String,
    /// None với `web`: khám từ bên ngoài không chấm điểm toàn diện.
    pub score: Option<u32>,
    pub verdict: Option<Verdict>,
    pub counts: Counts,
    pub overview: Vec<(String, String)>,
    pub findings: Vec<Finding>,
    pub coverage: Vec<(String, String)>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Counts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl Counts {
    pub fn of(findings: &[Finding]) -> Counts {
        let mut c = Counts::default();
        for f in findings {
            match f.severity {
                Severity::Critical => c.critical += 1,
                Severity::High => c.high += 1,
                Severity::Medium => c.medium += 1,
                Severity::Low => c.low += 1,
                Severity::Info => c.info += 1,
            }
        }
        c
    }
}

impl ReportData {
    pub fn new(kind: &'static str, title: String, target: String, findings: Vec<Finding>, scored: bool) -> ReportData {
        ReportData {
            tool_version: env!("CARGO_PKG_VERSION"),
            kind,
            title,
            target,
            score: scored.then(|| score(&findings)),
            verdict: scored.then(|| verdict(&findings)),
            counts: Counts::of(&findings),
            overview: vec![],
            findings,
            coverage: vec![],
            notes: vec![],
        }
    }
}

fn verdict_text(v: Verdict, l: Lang) -> &'static str {
    match v {
        Verdict::Pass => T::pass(l),
        Verdict::NeedsFix => T::needs_fix(l),
        Verdict::Fail => T::fail(l),
    }
}

/// Tối đa 5 việc ưu tiên cao nhất, mỗi luật một việc.
fn top_actions(findings: &[Finding]) -> Vec<&Finding> {
    let mut seen = std::collections::HashSet::new();
    findings
        .iter()
        .filter(|f| f.severity >= Severity::Medium)
        .filter(|f| seen.insert(f.rule_id.clone()))
        .take(5)
        .collect()
}

fn location(f: &Finding) -> String {
    match f.line {
        Some(l) => format!("{}:{}", f.file, l),
        None => f.file.clone(),
    }
}

fn counts_line(c: &Counts) -> String {
    format!("🔴 {} · 🟠 {} · 🟡 {} · ⚪ {} · ℹ️ {}", c.critical, c.high, c.medium, c.low, c.info)
}

pub struct TextStyle {
    pub color: bool,
    pub compact: bool,
}

fn paint(s: &str, code: &str, on: bool) -> String {
    if on { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}

fn sev_color(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "1;31",
        Severity::High => "1;33",
        Severity::Medium => "33",
        Severity::Low => "37",
        Severity::Info => "36",
    }
}

pub fn render_text(r: &ReportData, l: Lang, st: &TextStyle) -> String {
    let c = st.color;
    let mut o = String::new();
    o += &paint(&format!("{} — {}", r.title, r.target), "1", c);
    o += "\n";
    if let (Some(s), Some(v)) = (r.score, r.verdict) {
        let vc = match v {
            Verdict::Pass => "1;32",
            Verdict::NeedsFix => "1;33",
            Verdict::Fail => "1;31",
        };
        o += &format!("{}: {}   {}: {}/100\n", T::verdict(l), paint(verdict_text(v, l), vc, c), T::score(l), s);
    }
    o += &format!("{}: {}\n", T::findings_count(l), counts_line(&r.counts));
    if !st.compact {
        for (k, v) in &r.overview {
            if k == "•" {
                o += &format!("  • {v}\n");
            } else {
                o += &format!("  {k}: {v}\n");
            }
        }
        let acts = top_actions(&r.findings);
        if !acts.is_empty() {
            o += &format!("\n{}\n", paint(T::todo_now(l), "1", c));
            for (i, f) in acts.iter().enumerate() {
                o += &format!("  {}. {} {} — {}\n", i + 1, f.severity.icon(), f.title, first_sentence(&f.fix));
            }
        }
    }
    o += "\n";
    if r.findings.is_empty() {
        o += T::no_findings(l);
        o += "\n";
    }
    for f in &r.findings {
        let review = if f.confidence == Confidence::Medium { format!(" ({})", T::needs_review(l)) } else { String::new() };
        o += &format!(
            "{} {}  {}{}\n",
            f.severity.icon(),
            paint(&f.rule_id, sev_color(f.severity), c),
            location(f),
            paint(&review, "2", c)
        );
        o += &format!("   {}\n", f.title);
        if !f.snippet.is_empty() {
            o += &format!("   {}\n", paint(&f.snippet, "2", c));
        }
        if let Some(n) = &f.note {
            o += &format!("   {}: {}\n", T::note(l), n);
        }
        if !st.compact {
            o += &format!("   {}: {}\n", T::why(l), f.why);
            o += &format!("   {}: {}\n", T::fix(l), f.fix);
        }
        o += "\n";
    }
    if !st.compact {
        for n in &r.notes {
            o += &format!("{n}\n");
        }
        if !r.coverage.is_empty() {
            o += &format!("{}\n", paint(T::coverage(l), "1", c));
            for (k, v) in &r.coverage {
                o += &format!("  {k}: {v}\n");
            }
        }
    }
    o
}

fn first_sentence(s: &str) -> &str {
    match s.find(". ") {
        Some(i) => &s[..i + 1],
        None => s,
    }
}

fn md_escape_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

pub fn render_markdown(r: &ReportData, l: Lang) -> String {
    let mut o = String::new();
    o += &format!("# {}\n\n", r.title);
    o += &format!("- **{}:** `{}`\n", T::target(l), r.target);
    o += &format!("- vibeguard {}\n", r.tool_version);
    o += "\n";
    o += &format!("## 1. {}\n\n", T::verdict(l));
    if let (Some(s), Some(v)) = (r.score, r.verdict) {
        o += &format!("**{}** — {}: **{}/100**\n\n", verdict_text(v, l), T::score(l), s);
    }
    o += &format!("{}: {}\n\n", T::findings_count(l), counts_line(&r.counts));
    o += &format!("## 2. {}\n\n", T::overview(l));
    for (k, v) in &r.overview {
        if k == "•" {
            o += &format!("- {v}\n");
        } else {
            o += &format!("- **{k}:** {v}\n");
        }
    }
    o += "\n";
    let acts = top_actions(&r.findings);
    if !acts.is_empty() {
        o += &format!("## 3. {}\n\n", T::todo_now(l));
        for (i, f) in acts.iter().enumerate() {
            o += &format!("{}. {} **{}** — {}\n", i + 1, f.severity.icon(), f.title, f.fix);
        }
        o += "\n";
    }
    o += &format!("## 4. {}\n\n", T::details(l));
    if r.findings.is_empty() {
        o += T::no_findings(l);
        o += "\n\n";
    }
    for f in &r.findings {
        let review = if f.confidence == Confidence::Medium { format!(" _({})_", T::needs_review(l)) } else { String::new() };
        o += &format!("### {} `{}` — {}{}\n\n", f.severity.icon(), f.rule_id, f.title, review);
        o += &format!("`{}`\n\n", location(f));
        if !f.snippet.is_empty() {
            o += &format!("```\n{}\n```\n\n", f.snippet);
        }
        if let Some(n) = &f.note {
            o += &format!("- **{}:** {}\n", T::note(l), n);
        }
        o += &format!("- **{}:** {}\n- **{}:** {}\n\n", T::why(l), f.why, T::fix(l), f.fix);
    }
    for n in &r.notes {
        o += &format!("{n}\n\n");
    }
    if !r.coverage.is_empty() {
        o += &format!("## {}\n\n| | |\n|---|---|\n", T::coverage(l));
        for (k, v) in &r.coverage {
            o += &format!("| {} | {} |\n", md_escape_cell(k), md_escape_cell(v));
        }
        o += "\n";
    }
    o
}

pub fn render_json(r: &ReportData) -> String {
    serde_json::to_string_pretty(r).unwrap_or_else(|_| "{}".into())
}

/// Từ kết quả `scan` sang dữ liệu báo cáo.
pub fn from_scan(rep: &crate::scan::ScanReport, l: Lang) -> ReportData {
    let mut r = ReportData::new("scan", T::report_title(l).to_string(), rep.target.clone(), rep.findings.clone(), true);
    let stacks_label = match l {
        Lang::Vi => "Nền tảng",
        Lang::En => "Stack",
    };
    if rep.projects.is_empty() {
        r.overview.push((stacks_label.into(), "-".into()));
    }
    for p in &rep.projects {
        r.overview.push((stacks_label.into(), p.label()));
    }
    for line in &rep.overview {
        r.overview.push(("WordPress".into(), line.clone()));
    }
    r.overview.push((T::files_scanned(l).into(), rep.files_scanned.to_string()));
    let skipped = rep.skipped_large + rep.skipped_binary;
    if skipped > 0 {
        let detail = match l {
            Lang::Vi => format!("{skipped} ({} file lớn hơn 2 MB, {} file nhị phân)", rep.skipped_large, rep.skipped_binary),
            Lang::En => format!("{skipped} ({} larger than 2 MB, {} binary)", rep.skipped_large, rep.skipped_binary),
        };
        r.overview.push((T::files_skipped(l).into(), detail));
    }
    if rep.skipped_unsafe_zip > 0 {
        let k = match l {
            Lang::Vi => "Mục zip không an toàn đã bỏ (zip-slip, symlink)",
            Lang::En => "Unsafe zip entries skipped (zip-slip, symlink)",
        };
        r.overview.push((k.into(), rep.skipped_unsafe_zip.to_string()));
    }
    r.coverage.push((T::rules_run(l).into(), rep.rules_run.len().to_string()));
    if !rep.rules_disabled.is_empty() {
        r.coverage.push((T::rules_disabled(l).into(), rep.rules_disabled.join(", ")));
    }
    if !rep.ignored.is_empty() {
        let mut v: Vec<String> =
            rep.ignored.iter().map(|(f, why)| format!("{} {} ({})", f.rule_id, location(f), why)).take(20).collect();
        if rep.ignored.len() > 20 {
            v.push(format!("… +{}", rep.ignored.len() - 20));
        }
        r.coverage.push((T::ignored_by_config(l).into(), v.join("; ")));
    }
    r
}
