//! Siêu dữ liệu luật, đọc từ `rules-data/rules.toml` nhúng trong binary.

use crate::finding::{Category, Confidence, Finding, Severity};
use crate::i18n::Lang;
use serde::Deserialize;
use std::sync::LazyLock;

const RULES_TOML: &str = include_str!("../rules-data/rules.toml");

#[derive(Debug, Clone, Deserialize)]
pub struct RuleMeta {
    pub id: String,
    pub severity: Severity,
    pub category: Category,
    pub title_vi: String,
    pub why_vi: String,
    pub fix_vi: String,
    pub title_en: String,
    pub why_en: String,
    pub fix_en: String,
    /// Cách sửa riêng theo nền tảng (khoá: `Stack::key()`), thay cho `fix_vi` khi biết nền tảng.
    #[serde(default)]
    pub fix_vi_by_stack: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub fix_en_by_stack: std::collections::BTreeMap<String, String>,
}

impl RuleMeta {
    pub fn fix_for(&self, lang: Lang, stack: Option<&str>) -> &str {
        let m = match lang {
            Lang::Vi => &self.fix_vi_by_stack,
            Lang::En => &self.fix_en_by_stack,
        };
        stack.and_then(|k| m.get(k)).map(String::as_str).unwrap_or_else(|| self.fix(lang))
    }
    pub fn title(&self, lang: Lang) -> &str {
        match lang {
            Lang::Vi => &self.title_vi,
            Lang::En => &self.title_en,
        }
    }
    pub fn why(&self, lang: Lang) -> &str {
        match lang {
            Lang::Vi => &self.why_vi,
            Lang::En => &self.why_en,
        }
    }
    pub fn fix(&self, lang: Lang) -> &str {
        match lang {
            Lang::Vi => &self.fix_vi,
            Lang::En => &self.fix_en,
        }
    }
}

#[derive(Deserialize)]
struct RulesFile {
    rule: Vec<RuleMeta>,
}

static RULES: LazyLock<Vec<RuleMeta>> = LazyLock::new(|| {
    toml::from_str::<RulesFile>(RULES_TOML)
        .expect("rules-data/rules.toml không hợp lệ")
        .rule
});

pub fn all() -> &'static [RuleMeta] {
    &RULES
}

pub fn get(id: &str) -> Option<&'static RuleMeta> {
    RULES.iter().find(|r| r.id.eq_ignore_ascii_case(id))
}

/// Một lần luật khớp, trước khi gắn câu chữ.
#[derive(Debug, Clone)]
pub struct Hit {
    pub rule_id: &'static str,
    pub file: String,
    pub line: Option<u32>,
    pub snippet: String,
    pub confidence: Confidence,
    pub note: Option<String>,
    /// Ghi đè mức độ mặc định (ví dụ WEB-STACK-VULNERABLE theo CVSS).
    pub severity: Option<Severity>,
    /// Nền tảng của file, để chọn cách sửa phù hợp.
    pub stack_key: Option<&'static str>,
}

impl Hit {
    pub fn new(rule_id: &'static str, file: &str, line: Option<u32>, snippet: impl Into<String>) -> Hit {
        Hit {
            rule_id,
            file: file.to_string(),
            line,
            snippet: snippet.into(),
            confidence: Confidence::High,
            note: None,
            severity: None,
            stack_key: None,
        }
    }
    pub fn medium(mut self) -> Hit {
        self.confidence = Confidence::Medium;
        self
    }
    pub fn conf(mut self, c: Confidence) -> Hit {
        self.confidence = c;
        self
    }
    pub fn note(mut self, n: impl Into<String>) -> Hit {
        self.note = Some(n.into());
        self
    }
    pub fn severity(mut self, s: Severity) -> Hit {
        self.severity = Some(s);
        self
    }

    pub fn into_finding(self, lang: Lang) -> Finding {
        let meta = get(self.rule_id).unwrap_or_else(|| panic!("thiếu siêu dữ liệu cho luật {}", self.rule_id));
        Finding {
            rule_id: meta.id.clone(),
            severity: self.severity.unwrap_or(meta.severity),
            category: meta.category,
            file: self.file,
            line: self.line,
            snippet: self.snippet,
            title: meta.title(lang).to_string(),
            why: meta.why(lang).to_string(),
            fix: meta.fix_for(lang, self.stack_key).to_string(),
            confidence: self.confidence,
            note: self.note,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_has_metadata() {
        let mut ids: Vec<&str> = crate::rules::RULE_IDS.to_vec();
        ids.extend_from_slice(crate::stacks::RULE_IDS);
        ids.extend_from_slice(crate::wordpress::RULE_IDS);
        ids.extend_from_slice(crate::web::RULE_IDS);
        for id in &ids {
            assert!(get(id).is_some(), "luật {id} chưa có trong rules.toml");
        }
        for r in all() {
            assert!(ids.contains(&r.id.as_str()), "rules.toml có {} nhưng động cơ không cài", r.id);
            assert!(!r.title_vi.is_empty() && !r.fix_vi.is_empty() && !r.why_vi.is_empty());
        }
    }
}
