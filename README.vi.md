# vibeguard

[English](README.md) · **Tiếng Việt**

Người gác cổng bảo mật cho dân vibecode: chặn lỗi ngay lúc AI viết code, quét mã nguồn (kể cả site WordPress tải về), khám server Linux và database, chấm form đăng ký/đăng nhập theo chuẩn OWASP/NIST. Báo cáo tiếng Việt.

> Trạng thái: **đang làm v0.1**. Đã có: `scan` (luật 4.1–4.3: secret, Supabase/Firebase, lỗi code chung; 4.7: nhận diện nền tảng và phiên bản theo thư mục con, luật riêng cho Next.js, React/Vue SPA, Express, Laravel, PHP thuần, Django, Flask, FastAPI và luật cơ bản cho Nuxt, SvelteKit, NestJS, Rails, Spring Boot, ASP.NET Core, Go, site tĩnh; 4.4: WordPress — code plugin/theme, cấu hình, checksum lõi và plugin, mã độc, đọc dump `--db`), `web` mức 1 và mức 2, `verify`, `rules`, `explain`. Chưa có: đăng nhập, khám server, `probe-auth`, hook, MCP, skill. Thiết kế: [DESIGN.md](DESIGN.md).

## Dùng thử

```bash
cargo build --release
./target/release/vibeguard scan .                          # quét thư mục, file .zip, hoặc --staged
./target/release/vibeguard scan ./site --db backup.sql      # site WordPress kèm dump database (chỉ đọc file)
./target/release/vibeguard web https://ten-mien.vn         # khám website từ bên ngoài, mức 1 (thụ động)
./target/release/vibeguard verify https://ten-mien.vn      # xác minh chủ site để chạy mức 2
./target/release/vibeguard web https://ten-mien.vn --verified
./target/release/vibeguard rules                           # danh sách luật
```

Với WordPress, vibeguard so file lõi và plugin từ wordpress.org với checksum gốc (chỉ gửi số phiên bản và tên plugin, cache ở `~/.vibeguard/cache`); thêm `--offline` để không gọi mạng.
Thêm `--out report.md` để xuất Markdown, `--json` cho CI, `--fail-on high` để đổi ngưỡng mã thoát.
`vibeguard web` mức 1 chỉ tải những gì người truy cập bình thường thấy (tối đa 50 trang + 100 file JS/CSS, 2 request/giây, tôn trọng robots.txt). Mức 2 chỉ chạy với site bạn đã xác minh là của mình.

## Hai lớp trong một repo
- **Động cơ (Rust):** CLI, hook Claude Code, MCP server, khám server qua script bash chỉ đọc. Nhanh, offline, kết quả cố định, không tốn token.
- **Bộ não (skill):** AI đọc kết quả của động cơ, bỏ báo nhầm, soi lỗi logic, đề xuất và áp dụng bản sửa khi được đồng ý.

## Giấy phép
[MIT](LICENSE) © 2026 dangkhoagms
