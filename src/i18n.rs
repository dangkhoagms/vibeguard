//! Câu chữ giao diện vi/en. Câu chữ của luật nằm trong rules-data/rules.toml.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum Lang {
    #[default]
    Vi,
    En,
}

macro_rules! t {
    ($($key:ident => $vi:expr, $en:expr;)*) => {
        pub struct T;
        impl T {
            $(pub fn $key(l: Lang) -> &'static str { match l { Lang::Vi => $vi, Lang::En => $en } })*
        }
    };
}

t! {
    report_title => "Báo cáo bảo mật vibeguard", "vibeguard security report";
    verdict => "Kết luận", "Verdict";
    pass => "ĐẠT", "PASS";
    needs_fix => "CẦN SỬA", "NEEDS FIX";
    fail => "KHÔNG ĐẠT", "FAIL";
    score => "Điểm an toàn", "Safety score";
    overview => "Khám tổng quát", "Overview";
    files_scanned => "File đã quét", "Files scanned";
    files_skipped => "File bỏ qua", "Files skipped";
    todo_now => "Việc cần làm ngay", "Do this now";
    details => "Chi tiết từng lỗi", "Findings";
    coverage => "Độ phủ", "Coverage";
    rules_run => "Luật đã chạy", "Rules run";
    rules_disabled => "Luật bị tắt", "Rules disabled";
    ignored_by_config => "Lỗi bỏ qua theo .vibeguard.toml", "Findings ignored by .vibeguard.toml";
    why => "Vì sao", "Why";
    fix => "Cách sửa", "Fix";
    note => "Ghi chú", "Note";
    needs_review => "cần xem lại", "needs review";
    no_findings => "Không tìm thấy lỗi nào.", "No findings.";
    findings_count => "Số lỗi", "Findings";
    target => "Đối tượng", "Target";
    web_title_l1 => "Khám từ bên ngoài, mức 1 (thụ động)", "External check, level 1 (passive)";
    web_title_l2 => "Khám từ bên ngoài, mức 2 (đã xác minh chủ site)", "External check, level 2 (verified owner)";
    web_no_score => "Khám từ bên ngoài không chấm điểm toàn diện.", "External checks do not produce a full score.";
    web_requests => "Số request đã gửi", "Requests sent";
    web_pages => "Trang đã tải", "Pages fetched";
    web_assets => "Tài nguyên JS/CSS đã tải", "JS/CSS assets fetched";
    web_stack => "Nền tảng nhận ra", "Detected stack";
    web_not_checked => "Không kiểm được khi không có mã nguồn", "Not checkable without source code";
    web_not_checked_list => "cách băm mật khẩu; IDOR và phân quyền; SQL injection bên trong; cấu hình server và database", "password hashing; IDOR and authorization; internal SQL injection; server and database configuration";
    web_next => "Bước tiếp theo", "Next steps";
    web_next_l1 => "Nếu đây là site của bạn: chạy `vibeguard verify <url>` để xác minh rồi `vibeguard web <url> --verified` (mức 2). Sau đó `vibeguard scan` mã nguồn và `vibeguard server` để khám đầy đủ.", "If this is your site: run `vibeguard verify <url>`, then `vibeguard web <url> --verified` (level 2). Then `vibeguard scan` the source and `vibeguard server` for a full check.";
    web_next_l2 => "Chạy `vibeguard scan` trên mã nguồn và `vibeguard server` trên server để khám đầy đủ.", "Run `vibeguard scan` on the source and `vibeguard server` on the server for a full check.";
    web_skipped => "Mục chưa kiểm", "Not checked";
}
