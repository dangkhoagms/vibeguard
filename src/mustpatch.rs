//! DEP-MUST-PATCH: danh sách "phải vá ngay" nhúng sẵn (DESIGN.md mục 4.5), dùng chung cho `scan` và `web`.
//! Chỉ ghi những mục đã kiểm chứng; tra OSV đầy đủ là việc của deps.rs (chặng sau).

use crate::detect::Stack;

pub struct Advisory {
    pub id: &'static str,
    pub summary_vi: &'static str,
    pub fixed: &'static str,
}

fn parse(v: &str) -> Vec<u32> {
    let mut x: Vec<u32> = v.split(['.', '-', '+']).take(3).map(|p| p.trim_start_matches('v').parse().unwrap_or(0)).collect();
    x.resize(3, 0);
    x
}

pub fn lt(a: &str, b: &str) -> bool {
    parse(a) < parse(b)
}

/// Lỗ hổng phải vá ngay áp cho phiên bản này, nếu có.
pub fn check(stack: Stack, version: &str) -> Option<Advisory> {
    let major = parse(version)[0];
    match stack {
        Stack::NextJs => {
            let bad = (major == 15 && lt(version, "15.5.18")) || (major == 16 && lt(version, "16.2.6"));
            bad.then_some(Advisory {
                id: "CVE-2026-44575",
                summary_vi: "vượt qua middleware của Next.js (kiểm đăng nhập trong middleware bị bỏ qua)",
                fixed: "15.5.18 / 16.2.6",
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next() {
        assert!(check(Stack::NextJs, "15.5.0").is_some());
        assert!(check(Stack::NextJs, "15.5.18").is_none());
        assert!(check(Stack::NextJs, "16.2.5").is_some());
        assert!(check(Stack::NextJs, "16.3.0").is_none());
        assert!(check(Stack::NextJs, "14.2.0").is_none());
    }
}
