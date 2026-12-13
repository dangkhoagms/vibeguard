//! robots.txt: nhóm `User-agent: vibeguard` nếu có, không thì nhóm `*`. Luật dài nhất thắng, Allow thắng khi bằng nhau.

#[derive(Debug, Default, Clone)]
pub struct Robots {
    rules: Vec<(bool, String)>,
}

impl Robots {
    pub fn parse(text: &str) -> Robots {
        let mut groups: Vec<(Vec<String>, Vec<(bool, String)>)> = Vec::new();
        let mut last_was_agent = false;
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            let Some((k, v)) = line.split_once(':') else { continue };
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
            match k.as_str() {
                "user-agent" => {
                    if !last_was_agent || groups.is_empty() {
                        groups.push((vec![], vec![]));
                    }
                    groups.last_mut().unwrap().0.push(v.to_ascii_lowercase());
                    last_was_agent = true;
                }
                "allow" | "disallow" => {
                    last_was_agent = false;
                    if let Some(g) = groups.last_mut()
                        && !(k == "disallow" && v.is_empty())
                    {
                        g.1.push((k == "allow", v));
                    }
                }
                _ => last_was_agent = false,
            }
        }
        let pick = groups
            .iter()
            .find(|g| g.0.iter().any(|a| a.contains("vibeguard")))
            .or_else(|| groups.iter().find(|g| g.0.iter().any(|a| a == "*")));
        Robots { rules: pick.map(|g| g.1.clone()).unwrap_or_default() }
    }

    pub fn allowed(&self, path: &str) -> bool {
        let mut best: Option<(usize, bool)> = None;
        for (allow, pat) in &self.rules {
            if let Some(len) = match_len(pat, path) {
                match best {
                    Some((l, a)) if l > len || (l == len && a) => {}
                    _ => best = Some((len, *allow)),
                }
            }
        }
        best.is_none_or(|(_, a)| a)
    }
}

/// Khớp mẫu robots (`*` và `$` cuối) với đầu đường dẫn; trả độ dài mẫu nếu khớp.
fn match_len(pat: &str, path: &str) -> Option<usize> {
    let anchored = pat.ends_with('$');
    let p = pat.trim_end_matches('$');
    let parts: Vec<&str> = p.split('*').collect();
    let mut pos = 0;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            if !path.starts_with(part) {
                return None;
            }
            pos = part.len();
        } else {
            let found = path[pos..].find(part)?;
            pos += found + part.len();
        }
    }
    if anchored && pos != path.len() && !p.ends_with('*') {
        return None;
    }
    Some(pat.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        let r = Robots::parse("User-agent: *\nDisallow: /admin\nAllow: /admin/public\nDisallow: /*.pdf$\n\nUser-agent: other\nDisallow: /\n");
        assert!(r.allowed("/"));
        assert!(!r.allowed("/admin/x"));
        assert!(r.allowed("/admin/public/a"));
        assert!(!r.allowed("/a/b.pdf"));
        assert!(r.allowed("/a/b.pdf?x"));
        let r = Robots::parse("User-agent: vibeguard\nDisallow: /\nUser-agent: *\nDisallow:\n");
        assert!(!r.allowed("/x"));
    }
}
