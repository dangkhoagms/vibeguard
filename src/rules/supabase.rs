//! 4.2 Supabase: RLS, policy, hàm SECURITY DEFINER trong migration.
//! Gom mọi file .sql của dự án Supabase vì CREATE TABLE và ENABLE RLS thường nằm ở hai migration khác nhau.

use super::ProjectCtx;
use super::util::{line_of, snippet};
use crate::ruledb::Hit;
use crate::walk::SourceFile;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// Một câu lệnh SQL kèm vị trí.
#[derive(Debug)]
pub struct Stmt<'a> {
    pub text: &'a str,
    pub start: usize,
}

/// Tách câu lệnh theo `;`, bỏ qua dấu `;` trong chuỗi, comment và thân hàm `$$…$$`.
pub fn split_statements(sql: &str) -> Vec<Stmt<'_>> {
    let b = sql.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut start = 0;
    let mut dollar: Option<String> = None;
    while i < b.len() {
        if let Some(tag) = &dollar {
            if sql[i..].starts_with(tag.as_str()) {
                i += tag.len();
                dollar = None;
            } else {
                i += 1;
            }
            continue;
        }
        match b[i] {
            b'\'' => {
                i += 1;
                while i < b.len() && b[i] != b'\'' {
                    i += 1;
                }
                i += 1;
            }
            b'-' if b.get(i + 1) == Some(&b'-') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
            }
            b'$' => {
                let rest = &sql[i + 1..];
                let end = rest.find('$').filter(|&e| rest[..e].chars().all(|c| c.is_alphanumeric() || c == '_'));
                if let Some(e) = end {
                    let tag = format!("${}$", &rest[..e]);
                    i += tag.len();
                    dollar = Some(tag);
                } else {
                    i += 1;
                }
            }
            b';' => {
                out.push(Stmt { text: &sql[start..i], start });
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }
    if !sql[start.min(sql.len())..].trim().is_empty() {
        out.push(Stmt { text: &sql[start..], start });
    }
    out.into_iter().map(strip_leading_comments).filter(|s| !s.text.trim().is_empty()).collect()
}

/// Bỏ khoảng trắng và comment `--` / `/* */` ở đầu câu lệnh, giữ đúng vị trí byte.
fn strip_leading_comments(st: Stmt<'_>) -> Stmt<'_> {
    let mut t = st.text;
    let mut start = st.start;
    loop {
        let trimmed = t.trim_start();
        start += t.len() - trimmed.len();
        t = trimmed;
        if t.starts_with("--") {
            let cut = t.find('\n').map(|i| i + 1).unwrap_or(t.len());
            start += cut;
            t = &t[cut..];
        } else if t.starts_with("/*") {
            let cut = t.find("*/").map(|i| i + 2).unwrap_or(t.len());
            start += cut;
            t = &t[cut..];
        } else {
            return Stmt { text: t, start };
        }
    }
}

const IDENT: &str = r#"(?:"?(\w+)"?\.)?"?(\w+)"?"#;

static CREATE_TABLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?is)^\s*create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?{IDENT}")).unwrap());
static ENABLE_RLS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?is)^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{IDENT}\s+enable\s+row\s+level\s+security"))
        .unwrap()
});
static DISABLE_RLS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?is)^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{IDENT}\s+disable\s+row\s+level\s+security"))
        .unwrap()
});
static CREATE_POLICY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r#"(?is)^\s*create\s+policy\s+(?:"[^"]*"|\w+)\s+on\s+{IDENT}"#)).unwrap());
static POLICY_FOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)\bfor\s+(all|select|insert|update|delete)\b").unwrap());
static POLICY_TO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)\bto\s+([\w\s,]+?)(?:\s+using|\s+with|$)").unwrap());
static TRUE_CLAUSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)\b(using|with\s+check)\s*\(\s*true\s*\)").unwrap());
static CREATE_FN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?is)^\s*create\s+(?:or\s+replace\s+)?function\s+{IDENT}\s*\(")).unwrap()
});
static REVOKE_FN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?is)^\s*revoke\s+(?:execute|all)(?:\s+privileges)?\s+on\s+function\s+{IDENT}[^;]*\bfrom\b([^;]*)"))
        .unwrap()
});
static REVOKE_ALL_FNS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)^\s*(?:alter\s+default\s+privileges[^;]*)?revoke\s+(?:execute|all)[^;]*\bon\s+(?:all\s+)?functions\b[^;]*\bfrom\b[^;]*\banon\b").unwrap()
});

fn in_public(schema: Option<&str>) -> bool {
    schema.is_none_or(|s| s.eq_ignore_ascii_case("public"))
}

fn is_migration_sql(f: &SourceFile, ctx: &ProjectCtx) -> bool {
    if f.ext() != "sql" {
        return false;
    }
    let r = f.rel.to_ascii_lowercase();
    r.starts_with("supabase/") || r.contains("/supabase/") || (ctx.uses_supabase && (r.contains("migration") || r.contains("schema")))
}

struct Loc {
    file: String,
    line: u32,
    snip: String,
}

pub fn check_migrations(files: &[SourceFile], ctx: &ProjectCtx, out: &mut Vec<Hit>) {
    let sql_files: Vec<&SourceFile> = files.iter().filter(|f| is_migration_sql(f, ctx)).collect();
    if sql_files.is_empty() {
        return;
    }
    let mut tables: HashMap<String, Loc> = HashMap::new();
    let mut rls_on: HashSet<String> = HashSet::new();
    let mut with_policy: HashSet<String> = HashSet::new();
    let mut definer_fns: Vec<(String, Loc, bool)> = Vec::new();
    let mut revoked: HashSet<String> = HashSet::new();
    let mut revoke_all = false;

    // Tên file migration của Supabase bắt đầu bằng timestamp nên sắp xếp theo tên là đúng thứ tự chạy.
    let mut sorted = sql_files.clone();
    sorted.sort_by(|a, b| a.rel.cmp(&b.rel));
    for f in sorted {
        for st in split_statements(&f.content) {
            let loc = || Loc {
                file: f.rel.clone(),
                line: line_of(&f.content, st.start),
                snip: snippet(st.text.trim().lines().next().unwrap_or("")),
            };
            if let Some(c) = CREATE_TABLE.captures(st.text) {
                if in_public(c.get(1).map(|m| m.as_str())) {
                    let t = c[2].to_ascii_lowercase();
                    tables.entry(t).or_insert_with(loc);
                }
            } else if let Some(c) = ENABLE_RLS.captures(st.text) {
                if in_public(c.get(1).map(|m| m.as_str())) {
                    rls_on.insert(c[2].to_ascii_lowercase());
                }
            } else if let Some(c) = DISABLE_RLS.captures(st.text) {
                if in_public(c.get(1).map(|m| m.as_str())) {
                    rls_on.remove(&c[2].to_ascii_lowercase());
                }
            } else if let Some(c) = CREATE_POLICY.captures(st.text) {
                let t = c[2].to_ascii_lowercase();
                with_policy.insert(t.clone());
                let cmd = POLICY_FOR.captures(st.text).map(|c| c[1].to_ascii_lowercase()).unwrap_or_else(|| "all".into());
                let roles = POLICY_TO.captures(st.text).map(|c| c[1].to_ascii_lowercase()).unwrap_or_else(|| "public".into());
                let open_role = roles.contains("anon") || roles.contains("public");
                if cmd != "select" && open_role && TRUE_CLAUSE.is_match(st.text) {
                    let l = loc();
                    out.push(Hit::new("SUPA-POLICY-TRUE", &l.file, Some(l.line), l.snip).note(format!("{t} ({cmd})")));
                }
            } else if let Some(c) = CREATE_FN.captures(st.text) {
                let lower = st.text.to_ascii_lowercase();
                if in_public(c.get(1).map(|m| m.as_str())) && lower.contains("security definer") {
                    let has_search_path = Regex::new(r"(?is)\bset\s+search_path\b").unwrap().is_match(st.text);
                    definer_fns.push((c[2].to_ascii_lowercase(), loc(), has_search_path));
                }
            } else if let Some(c) = REVOKE_FN.captures(st.text) {
                let from = c[3].to_ascii_lowercase();
                if from.contains("anon") || from.contains("public") {
                    revoked.insert(c[2].to_ascii_lowercase());
                }
            } else if REVOKE_ALL_FNS.is_match(st.text) {
                revoke_all = true;
            }
        }
    }

    let mut names: Vec<_> = tables.keys().cloned().collect();
    names.sort();
    for t in names {
        let l = &tables[&t];
        if !rls_on.contains(&t) {
            out.push(Hit::new("SUPA-RLS-DISABLED", &l.file, Some(l.line), l.snip.clone()).note(t.clone()));
        } else if !with_policy.contains(&t) {
            out.push(Hit::new("SUPA-RLS-NO-POLICY", &l.file, Some(l.line), l.snip.clone()).note(t.clone()));
        }
    }
    for (name, l, has_sp) in definer_fns {
        let callable = !revoke_all && !revoked.contains(&name);
        if callable || !has_sp {
            let why = match (callable, has_sp) {
                (true, false) => "anon gọi được và thiếu search_path",
                (true, true) => "anon gọi được",
                _ => "thiếu search_path",
            };
            out.push(Hit::new("SUPA-RPC-DEFINER", &l.file, Some(l.line), l.snip).note(format!("{name}: {why}")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(files: &[(&str, &str)]) -> Vec<Hit> {
        let fs: Vec<SourceFile> = files.iter().map(|(r, c)| SourceFile::new(*r, *c)).collect();
        let mut out = Vec::new();
        check_migrations(&fs, &ProjectCtx { uses_supabase: true, ..Default::default() }, &mut out);
        out
    }

    #[test]
    fn splitter_respects_dollar_quotes() {
        let s = "create function f() returns void as $$ begin; select 1; end; $$ language plpgsql; select 2;";
        assert_eq!(split_statements(s).len(), 2);
    }

    #[test]
    fn rls_across_files() {
        let h = run(&[
            ("supabase/migrations/001.sql", "create table public.notes (id uuid);\ncreate table todos (id int);\ncreate table private.x(id int);"),
            ("supabase/migrations/002.sql", "alter table public.notes enable row level security;\ncreate policy \"own\" on public.notes for select using (auth.uid() = user_id);"),
        ]);
        let ids: Vec<_> = h.iter().map(|h| (h.rule_id, h.note.clone().unwrap())).collect();
        assert_eq!(ids, vec![("SUPA-RLS-DISABLED", "todos".to_string())]);
    }

    #[test]
    fn policy_true_and_definer() {
        let h = run(&[(
            "supabase/migrations/001.sql",
            "create table t(id int);\nalter table t enable row level security;\ncreate policy p on t for insert to anon with check (true);\ncreate policy r on t for select using (true);\ncreate or replace function public.give_admin() returns void language sql security definer as $$ update profiles set admin = true; $$;\n",
        )]);
        let ids: Vec<_> = h.iter().map(|h| h.rule_id).collect();
        assert_eq!(ids, vec!["SUPA-POLICY-TRUE", "SUPA-RPC-DEFINER"]);
    }

    #[test]
    fn definer_ok_when_revoked() {
        let h = run(&[(
            "supabase/migrations/001.sql",
            "create function public.f() returns int language sql security definer set search_path = '' as $$ select 1 $$;\nrevoke execute on function public.f() from anon, public;",
        )]);
        assert!(h.is_empty(), "{h:?}");
    }
}
