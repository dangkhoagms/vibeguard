//! 4.2 FIREBASE-RULES-OPEN: firestore.rules, storage.rules, database.rules.json.

use super::util::snippet;
use crate::ruledb::Hit;
use crate::walk::SourceFile;
use regex::Regex;
use std::sync::LazyLock;

/// `allow read, write: if true;` hoặc `allow read, write;` (không điều kiện = cho phép).
static ALLOW: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\ballow\s+([a-z,\s]+?)\s*(?::\s*if\s+(true)\s*)?;").unwrap());
static RTDB: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""\.(read|write)"\s*:\s*"?true"?"#).unwrap());

pub fn check(f: &SourceFile, out: &mut Vec<Hit>) {
    let name = f.name();
    let is_rules = name.ends_with(".rules") || name == "firestore.rules" || name == "storage.rules";
    let is_rtdb = name == "database.rules.json" || (name.ends_with(".json") && f.rel.contains("rules") && f.content.contains("\".read\""));
    if !is_rules && !is_rtdb {
        return;
    }
    for (i, line) in f.content.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        let ln = Some(i as u32 + 1);
        if is_rules {
            for c in ALLOW.captures_iter(line) {
                let ops = &c[1];
                // `allow read: if request.auth != null;` không khớp vì regex chỉ nhận `if true` hoặc không điều kiện.
                let writes = ["write", "create", "update", "delete"].iter().any(|w| ops.contains(w));
                let hit = Hit::new("FIREBASE-RULES-OPEN", &f.rel, ln, snippet(line));
                out.push(if writes { hit } else { hit.medium().note("chỉ mở quyền đọc: kiểm lại xem dữ liệu có thật sự công khai không") });
            }
        } else {
            for c in RTDB.captures_iter(line) {
                let hit = Hit::new("FIREBASE-RULES-OPEN", &f.rel, ln, snippet(line));
                out.push(if &c[1] == "write" { hit } else { hit.medium() });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(rel: &str, c: &str) -> Vec<Hit> {
        let mut out = Vec::new();
        check(&SourceFile::new(rel, c), &mut out);
        out
    }

    #[test]
    fn open_rules() {
        assert_eq!(run("firestore.rules", "match /{d=**} {\n  allow read, write: if true;\n}").len(), 1);
        assert_eq!(run("firestore.rules", "allow read, write;").len(), 1);
        assert!(run("firestore.rules", "allow read, write: if request.auth != null;").is_empty());
        assert!(run("firestore.rules", "allow read: if request.auth.uid == uid;").is_empty());
        let h = run("database.rules.json", r#"{ "rules": { ".read": true, ".write": "auth != null" } }"#);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].confidence, crate::finding::Confidence::Medium);
    }
}
