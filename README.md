# vibeguard

Người gác cổng bảo mật cho dân vibecode: chặn lỗi ngay lúc AI viết code, quét mã nguồn (kể cả site WordPress tải về), khám server Linux và database, chấm form đăng ký/đăng nhập theo chuẩn OWASP/NIST. Báo cáo tiếng Việt.

> Trạng thái: **đang thiết kế**, chưa có code. Xem [DESIGN.md](DESIGN.md).

## Hai lớp trong một repo
- **Động cơ (Rust):** CLI, hook Claude Code, MCP server, khám server qua script bash chỉ đọc. Nhanh, offline, kết quả cố định, không tốn token.
- **Bộ não (skill):** AI đọc kết quả của động cơ, bỏ báo nhầm, soi lỗi logic, đề xuất và áp dụng bản sửa khi được đồng ý.
