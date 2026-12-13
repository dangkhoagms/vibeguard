//! Chạy `scan` trên từng dự án mẫu trong tests/fixtures và so với expected.json (DESIGN.md mục 7).
//! Fixture được chép sang thư mục tạm (ngoài repo git) và thay `__FAKE_*__` bằng key giả dựng lúc chạy.
//! VIBEGUARD_BLESS=1 cargo test --test fixtures_test  → ghi lại expected.json từ kết quả hiện tại.

use std::path::Path;
use vibeguard::i18n::Lang;
use vibeguard::scan::{ScanOptions, scan_path};
use vibeguard::testkeys::fill_placeholders;

fn copy_fixture(src: &Path, dst: &Path) {
    for e in std::fs::read_dir(src).unwrap() {
        let e = e.unwrap();
        let name = e.file_name();
        if name == "expected.json" {
            continue;
        }
        let to = dst.join(&name);
        if e.file_type().unwrap().is_dir() {
            std::fs::create_dir_all(&to).unwrap();
            copy_fixture(&e.path(), &to);
        } else {
            let text = std::fs::read_to_string(e.path()).unwrap();
            std::fs::write(&to, fill_placeholders(&text)).unwrap();
        }
    }
}

fn run_fixture(name: &str) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    let tmp = tempfile::tempdir().unwrap();
    copy_fixture(&src, tmp.path());
    // Checksum WordPress lấy từ cache dựng sẵn trong tests/wp-cache (không gọi mạng khi test).
    let cache = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/wp-cache");
    let rep = scan_path(tmp.path(), &ScanOptions { lang: Lang::Vi, staged: false, offline: true, cache_dir: Some(cache), ..Default::default() }).unwrap();
    let mut got: Vec<String> = rep
        .findings
        .iter()
        .map(|f| format!("{} {}:{}", f.rule_id, f.file, f.line.map(|l| l.to_string()).unwrap_or_default()))
        .collect();
    got.sort();
    // Không bao giờ để lộ key giả nguyên vẹn trong bằng chứng.
    for f in &rep.findings {
        for secret in [vibeguard::testkeys::openai_key(), vibeguard::testkeys::stripe_live_key(), vibeguard::testkeys::aws_access_key()] {
            assert!(!f.snippet.contains(&secret), "{name}: snippet lộ secret: {}", f.snippet);
        }
    }
    let exp_path = src.join("expected.json");
    if std::env::var_os("VIBEGUARD_BLESS").is_some() {
        std::fs::write(&exp_path, serde_json::to_string_pretty(&got).unwrap() + "\n").unwrap();
        return;
    }
    let expected: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&exp_path).unwrap()).unwrap();
    let missing: Vec<_> = expected.iter().filter(|e| !got.contains(e)).collect();
    let extra: Vec<_> = got.iter().filter(|g| !expected.contains(g)).collect();
    assert!(missing.is_empty() && extra.is_empty(), "{name}\n  thiếu (không bắt được): {missing:#?}\n  thừa (báo nhầm): {extra:#?}");
}

#[test]
fn nextjs_supabase() {
    run_fixture("nextjs-supabase");
}
#[test]
fn vite_firebase() {
    run_fixture("vite-firebase");
}
#[test]
fn express_api() {
    run_fixture("express-api");
}
#[test]
fn python_fastapi() {
    run_fixture("python-fastapi");
}
#[test]
fn safe_traps_no_false_positives() {
    run_fixture("safe-traps");
}

#[test]
fn zip_input_and_env_committed_in_git() {
    // zip
    let tmp = tempfile::tempdir().unwrap();
    let z = tmp.path().join("site.zip");
    {
        use std::io::Write;
        let mut w = zip::ZipWriter::new(std::fs::File::create(&z).unwrap());
        w.start_file("wp-content/plugins/x/x.php", zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(b"<?php\neval(base64_decode($_POST['c']));\n").unwrap();
        w.finish().unwrap();
    }
    let rep = scan_path(&z, &ScanOptions { lang: Lang::Vi, staged: false, offline: true, ..Default::default() }).unwrap();
    assert_eq!(rep.findings.len(), 1);
    assert_eq!(rep.findings[0].rule_id, "MAL-OBFUSCATED-EVAL");
    assert_eq!(rep.findings[0].severity, vibeguard::finding::Severity::Critical);

    // git: .env bị theo dõi dù sau đó mới thêm vào .gitignore
    let repo = tempfile::tempdir().unwrap();
    let r = repo.path();
    let git = |args: &[&str]| {
        let ok = std::process::Command::new("git").arg("-C").arg(r).args(args).output().unwrap().status.success();
        assert!(ok, "git {args:?}");
    };
    git(&["init", "-q"]);
    std::fs::write(r.join(".env"), "DB_PASSWORD=x\n").unwrap();
    git(&["add", ".env"]);
    std::fs::write(r.join(".gitignore"), ".env\n").unwrap();
    std::fs::write(r.join(".env.production"), "A=1\n").unwrap(); // không bị .gitignore che
    let rep = scan_path(r, &ScanOptions { lang: Lang::Vi, staged: false, offline: true, ..Default::default() }).unwrap();
    let mut files: Vec<_> = rep.findings.iter().filter(|f| f.rule_id == "SECRET-ENV-COMMITTED").map(|f| f.file.clone()).collect();
    files.sort();
    assert_eq!(files, [".env", ".env.production"]);

    // --staged
    let rep = scan_path(r, &ScanOptions { lang: Lang::Vi, staged: true, offline: true, ..Default::default() }).unwrap();
    assert!(rep.findings.iter().any(|f| f.rule_id == "SECRET-ENV-COMMITTED" && f.file == ".env"));
}

#[test]
fn config_ignore_needs_reason_and_works() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.js"), "el.innerHTML = x\n").unwrap();
    std::fs::write(tmp.path().join(".vibeguard.toml"), "[[ignore]]\nrule = \"CODE-XSS-SINK\"\npath = \"a.js\"\nreason = \"x đã được lọc ở server\"\n").unwrap();
    let rep = scan_path(tmp.path(), &ScanOptions { lang: Lang::Vi, staged: false, offline: true, ..Default::default() }).unwrap();
    assert!(rep.findings.is_empty());
    assert_eq!(rep.ignored.len(), 1);
    std::fs::write(tmp.path().join(".vibeguard.toml"), "[[ignore]]\nrule = \"CODE-XSS-SINK\"\n").unwrap();
    assert!(scan_path(tmp.path(), &ScanOptions { lang: Lang::Vi, staged: false, offline: true, ..Default::default() }).is_err());
}
#[test]
fn laravel_app() {
    run_fixture("laravel-app");
}
#[test]
fn php_thuan() {
    run_fixture("php-thuan");
}
#[test]
fn django_app() {
    run_fixture("django-app");
}
#[test]
fn flask_app() {
    run_fixture("flask-app");
}
#[test]
fn react_vite_spa() {
    run_fixture("react-vite-spa");
}
#[test]
fn group_b() {
    run_fixture("group-b");
}
#[test]
fn monorepo() {
    run_fixture("monorepo");
}
#[test]
fn wordpress_site() {
    run_fixture("wordpress-site");
}

#[test]
fn wordpress_db_dump() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/wordpress-site");
    let tmp = tempfile::tempdir().unwrap();
    copy_fixture(&src, tmp.path());
    let opts = ScanOptions {
        lang: Lang::Vi,
        offline: true,
        db: Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/wp-db.sql")),
        cache_dir: Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/wp-cache")),
        ..Default::default()
    };
    let rep = scan_path(tmp.path(), &opts).unwrap();
    let of = |id: &str| rep.findings.iter().filter(|f| f.rule_id == id).map(|f| f.snippet.clone()).collect::<Vec<_>>();
    assert_eq!(of("WPDB-ADMIN-LIST").len(), 2);
    assert_eq!(of("WPDB-SITEURL-MISMATCH").len(), 1);
    assert_eq!(of("WPDB-INJECTED-SCRIPT").len(), 2);
    // akismet có trong mã nguồn, ghost thì không.
    assert_eq!(of("WPDB-ACTIVE-PLUGIN-MISSING"), vec!["ghost/ghost.php".to_string()]);
    assert!(rep.findings.iter().all(|f| !f.snippet.contains("a@b.c") && !f.snippet.contains("$P$")));
}
