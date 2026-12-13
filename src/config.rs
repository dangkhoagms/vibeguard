//! `.vibeguard.toml` ở gốc dự án (DESIGN.md mục 5, "Cấu hình").

use crate::finding::{Finding, Severity};
use anyhow::{Context, Result, bail};
use globset::{Glob, GlobMatcher};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    disable: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    fail_on: Option<String>,
    #[serde(default)]
    ignore: Vec<RawIgnore>,
    #[serde(default)]
    trusted_packages: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIgnore {
    rule: Option<String>,
    path: Option<String>,
    reason: Option<String>,
}

#[derive(Debug)]
pub struct IgnoreEntry {
    pub rule: Option<String>,
    pub path: Option<GlobMatcher>,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct Config {
    pub disable: Vec<String>,
    pub exclude: Vec<GlobMatcher>,
    pub fail_on: Option<Severity>,
    pub ignore: Vec<IgnoreEntry>,
    pub trusted_packages: Vec<String>,
}

fn glob(p: &str) -> Result<GlobMatcher> {
    Ok(Glob::new(p).with_context(|| format!("mẫu đường dẫn không hợp lệ: {p}"))?.compile_matcher())
}

impl Config {
    pub fn load(root: &Path) -> Result<Config> {
        let path = root.join(".vibeguard.toml");
        if !path.is_file() {
            return Ok(Config::default());
        }
        let text = std::fs::read_to_string(&path).with_context(|| format!("không đọc được {}", path.display()))?;
        Config::parse(&text).with_context(|| format!("lỗi trong {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Config> {
        let raw: RawConfig = toml::from_str(text)?;
        let fail_on = match raw.fail_on {
            Some(s) => Some(Severity::parse(&s).with_context(|| format!("fail_on không hợp lệ: {s}"))?),
            None => None,
        };
        let mut ignore = Vec::new();
        for (i, ig) in raw.ignore.into_iter().enumerate() {
            let reason = ig.reason.unwrap_or_default();
            if reason.trim().is_empty() {
                bail!("mục [[ignore]] thứ {} thiếu `reason`: mỗi lần bỏ qua phải có lý do", i + 1);
            }
            if ig.rule.is_none() && ig.path.is_none() {
                bail!("mục [[ignore]] thứ {} cần ít nhất `rule` hoặc `path`", i + 1);
            }
            ignore.push(IgnoreEntry {
                rule: ig.rule,
                path: ig.path.as_deref().map(glob).transpose()?,
                reason,
            });
        }
        Ok(Config {
            disable: raw.disable,
            exclude: raw.exclude.iter().map(|p| glob(p)).collect::<Result<_>>()?,
            fail_on,
            ignore,
            trusted_packages: raw.trusted_packages,
        })
    }

    pub fn is_disabled(&self, rule: &str) -> bool {
        self.disable.iter().any(|d| d.eq_ignore_ascii_case(rule))
    }

    pub fn is_excluded(&self, rel: &str) -> bool {
        self.exclude.iter().any(|g| g.is_match(rel))
    }

    /// Trả về lý do nếu lỗi bị bỏ qua.
    pub fn ignored(&self, f: &Finding) -> Option<&str> {
        self.ignore
            .iter()
            .find(|ig| {
                ig.rule.as_deref().is_none_or(|r| r.eq_ignore_ascii_case(&f.rule_id))
                    && ig.path.as_ref().is_none_or(|g| g.is_match(&f.file))
            })
            .map(|ig| ig.reason.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_required() {
        let err = Config::parse("[[ignore]]\nrule = \"X\"\n").unwrap_err();
        assert!(format!("{err:#}").contains("reason"));
    }

    #[test]
    fn parses() {
        let c = Config::parse(
            r#"
disable = ["WP-FILE-EDIT-ON"]
exclude = ["docs/**"]
fail_on = "high"
[[ignore]]
rule = "SECRET-HIGH-ENTROPY"
path = "tests/fixtures/**"
reason = "dữ liệu giả cho test"
"#,
        )
        .unwrap();
        assert!(c.is_disabled("wp-file-edit-on"));
        assert!(c.is_excluded("docs/a/b.md"));
        assert_eq!(c.fail_on, Some(Severity::High));
        assert_eq!(c.ignore.len(), 1);
    }
}
