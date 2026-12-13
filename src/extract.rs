//! Giải nén zip an toàn: chặn zip-slip, không tạo symlink, giới hạn số file và dung lượng thực ghi ra đĩa.

use anyhow::{Context, Result, bail};
use std::io::{Read, Write};
use std::path::Path;

pub const MAX_ENTRIES: usize = 200_000;
pub const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct ExtractStats {
    pub files: usize,
    pub bytes: u64,
    pub skipped_unsafe: usize,
}

pub fn extract_zip(zip_path: &Path, dest: &Path) -> Result<ExtractStats> {
    extract_zip_limited(zip_path, dest, MAX_ENTRIES, MAX_TOTAL_BYTES)
}

pub fn extract_zip_limited(zip_path: &Path, dest: &Path, max_entries: usize, max_bytes: u64) -> Result<ExtractStats> {
    let file = std::fs::File::open(zip_path).with_context(|| format!("không mở được {}", zip_path.display()))?;
    let mut archive = zip::ZipArchive::new(file).context("file zip hỏng hoặc không phải zip")?;
    if archive.len() > max_entries {
        bail!("file zip có {} mục, vượt giới hạn {} (nghi bom giải nén)", archive.len(), max_entries);
    }
    let mut stats = ExtractStats::default();
    let mut buf = vec![0u8; 64 * 1024];
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        // enclosed_name() trả None với đường dẫn tuyệt đối hoặc có `..` thoát ra ngoài.
        let Some(rel) = entry.enclosed_name() else {
            stats.skipped_unsafe += 1;
            continue;
        };
        let is_symlink = entry.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000);
        if is_symlink {
            stats.skipped_unsafe += 1;
            continue;
        }
        let out = dest.join(&rel);
        if !out.starts_with(dest) {
            stats.skipped_unsafe += 1;
            continue;
        }
        if entry.is_dir() {
            std::fs::create_dir_all(&out)?;
            continue;
        }
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Không đặt quyền thực thi: chỉ ghi nội dung để đọc.
        let mut f = std::fs::File::create(&out)?;
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            stats.bytes += n as u64;
            if stats.bytes > max_bytes {
                bail!("dung lượng giải nén vượt giới hạn {} byte (nghi bom giải nén)", max_bytes);
            }
            f.write_all(&buf[..n])?;
        }
        stats.files += 1;
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;

    fn make_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let f = std::fs::File::create(path).unwrap();
        let mut w = zip::ZipWriter::new(f);
        for (name, data) in entries {
            w.start_file(*name, SimpleFileOptions::default()).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap();
    }

    #[test]
    fn blocks_zip_slip() {
        let dir = tempfile::tempdir().unwrap();
        let z = dir.path().join("a.zip");
        make_zip(&z, &[("../evil.txt", b"x"), ("/abs.txt", b"x"), ("ok/a.php", b"<?php")]);
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let st = extract_zip(&z, &out).unwrap();
        // "../evil.txt" bị bỏ; "/abs.txt" được đưa về trong thư mục đích.
        assert_eq!(st.files, 2);
        assert_eq!(st.skipped_unsafe, 1);
        assert!(!dir.path().join("evil.txt").exists());
        assert!(out.join("ok/a.php").exists());
    }

    #[test]
    fn size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let z = dir.path().join("b.zip");
        let big = vec![b'a'; 10_000];
        make_zip(&z, &[("a", &big), ("b", &big)]);
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        assert!(extract_zip_limited(&z, &out, 100, 15_000).is_err());
    }
}
