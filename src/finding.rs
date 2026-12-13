//! Finding, Severity, điểm an toàn (DESIGN.md mục 3 và 6).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn icon(self) -> &'static str {
        match self {
            Severity::Critical => "🔴",
            Severity::High => "🟠",
            Severity::Medium => "🟡",
            Severity::Low => "⚪",
            Severity::Info => "ℹ️",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            "info" => Some(Severity::Info),
            _ => None,
        }
    }

    /// Điểm bị trừ cho mỗi lỗi (mục 6).
    pub fn penalty(self) -> u32 {
        match self {
            Severity::Critical => 25,
            Severity::High => 10,
            Severity::Medium => 3,
            Severity::Low => 1,
            Severity::Info => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Secret,
    Supabase,
    Firebase,
    Code,
    Wordpress,
    Dependency,
    Malware,
    Web,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    /// Cần người (hoặc skill AI) xem lại.
    Medium,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub category: Category,
    /// Đường dẫn tương đối (dấu `/`) hoặc URL với `vibeguard web`.
    pub file: String,
    pub line: Option<u32>,
    /// Đoạn bằng chứng, secret đã được che.
    pub snippet: String,
    pub title: String,
    pub why: String,
    pub fix: String,
    pub confidence: Confidence,
    /// Ghi chú riêng cho lần phát hiện này (ví dụ loại key, phiên bản đã vá).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Pass,
    NeedsFix,
    Fail,
}

/// điểm = max(0, 100 − 25·Critical − 10·High − 3·Medium − 1·Low); mỗi luật trừ tối đa 3 lần.
pub fn score(findings: &[Finding]) -> u32 {
    let mut per_rule: HashMap<&str, u32> = HashMap::new();
    let mut total: u32 = 0;
    for f in findings {
        let n = per_rule.entry(f.rule_id.as_str()).or_insert(0);
        if *n < 3 {
            *n += 1;
            total += f.severity.penalty();
        }
    }
    100u32.saturating_sub(total)
}

pub fn verdict(findings: &[Finding]) -> Verdict {
    if findings.iter().any(|f| f.severity == Severity::Critical) {
        Verdict::Fail
    } else if findings.iter().any(|f| f.severity == Severity::High) {
        Verdict::NeedsFix
    } else {
        Verdict::Pass
    }
}

/// Che secret: giữ 4 ký tự đầu và cuối (mục 4.10: "kèm 4 ký tự đầu và cuối").
pub fn mask_secret(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 10 {
        return "****".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(rule: &str, sev: Severity) -> Finding {
        Finding {
            rule_id: rule.into(),
            severity: sev,
            category: Category::Code,
            file: "a".into(),
            line: None,
            snippet: String::new(),
            title: String::new(),
            why: String::new(),
            fix: String::new(),
            confidence: Confidence::High,
            note: None,
        }
    }

    #[test]
    fn score_caps_per_rule() {
        let v: Vec<_> = (0..10).map(|_| f("A", Severity::High)).collect();
        assert_eq!(score(&v), 70);
        let v = vec![f("A", Severity::Critical); 5];
        assert_eq!(score(&v), 25);
        let mut v = vec![f("A", Severity::Critical); 3];
        v.push(f("B", Severity::Critical));
        assert_eq!(score(&v), 0);
    }

    #[test]
    fn verdicts() {
        assert_eq!(verdict(&[]), Verdict::Pass);
        assert_eq!(verdict(&[f("A", Severity::Medium)]), Verdict::Pass);
        assert_eq!(verdict(&[f("A", Severity::High)]), Verdict::NeedsFix);
        assert_eq!(verdict(&[f("A", Severity::High), f("B", Severity::Critical)]), Verdict::Fail);
    }

    #[test]
    fn masking() {
        assert_eq!(mask_secret("sk-abcdefghijklmnop1234"), "sk-a…1234");
        assert!(!mask_secret("short").contains("short"));
    }
}
