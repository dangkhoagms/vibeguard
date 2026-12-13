use anyhow::Result;
use clap::{Parser, Subcommand};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use vibeguard::config::Config;
use vibeguard::finding::{Finding, Severity};
use vibeguard::i18n::Lang;
use vibeguard::report::{self, ReportData, TextStyle};
use vibeguard::{ruledb, scan, verify, web};

#[derive(Parser)]
#[command(name = "vibeguard", version, about = "Người gác cổng bảo mật cho dân vibecode")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args, Clone)]
struct OutputArgs {
    /// In JSON (schema tiếng Anh, cố định) cho CI
    #[arg(long)]
    json: bool,
    /// Ghi thêm báo cáo Markdown ra file
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// Ngôn ngữ báo cáo
    #[arg(long, value_enum, default_value = "vi")]
    lang: Lang,
    /// Bỏ màu và câu chữ thừa
    #[arg(long)]
    compact: bool,
    /// Mã thoát 1 khi có lỗi từ mức này trở lên (critical|high|medium|low)
    #[arg(long, value_name = "MỨC")]
    fail_on: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Quét thư mục dự án, mã nguồn tải về hoặc file zip
    Scan {
        /// Thư mục, file, hoặc file .zip (mặc định: thư mục hiện tại)
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Chỉ quét phần đã `git add` (dùng làm pre-commit)
        #[arg(long)]
        staged: bool,
        /// Không gọi mạng (checksum WordPress chỉ lấy từ cache ~/.vibeguard/cache)
        #[arg(long)]
        offline: bool,
        /// Dump database WordPress (.sql) để kiểm admin, siteurl, script bị chèn (chỉ đọc file)
        #[arg(long, value_name = "FILE.sql")]
        db: Option<PathBuf>,
        #[command(flatten)]
        o: OutputArgs,
    },
    /// Quét website từ bên ngoài, không cần mã nguồn (mức 1: thụ động)
    Web {
        url: String,
        /// Mức 2: kiểm chủ động, chỉ cho site đã xác minh bằng `vibeguard verify`
        #[arg(long)]
        verified: bool,
        /// Số trang tối đa (trần cứng 50)
        #[arg(long, default_value_t = web::MAX_PAGES)]
        max_pages: usize,
        /// In danh sách request đã gửi
        #[arg(long)]
        show_requests: bool,
        #[command(flatten)]
        o: OutputArgs,
    },
    /// Xác minh bạn là chủ site (file /.well-known/vibeguard-<mã>.txt)
    Verify { url: String },
    /// Liệt kê luật
    Rules {
        #[arg(long, value_enum, default_value = "vi")]
        lang: Lang,
    },
    /// Giải thích một luật
    Explain {
        rule: String,
        #[arg(long, value_enum, default_value = "vi")]
        lang: Lang,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("vibeguard: lỗi: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn emit(r: &ReportData, o: &OutputArgs) -> Result<()> {
    if let Some(p) = &o.out {
        std::fs::write(p, report::render_markdown(r, o.lang))?;
    }
    if o.json {
        println!("{}", report::render_json(r));
    } else {
        let color = !o.compact && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        print!("{}", report::render_text(r, o.lang, &TextStyle { color, compact: o.compact }));
        if let Some(p) = &o.out {
            eprintln!("Đã ghi báo cáo Markdown: {}", p.display());
        }
    }
    Ok(())
}

fn exit_for(findings: &[Finding], fail_on: Option<Severity>) -> ExitCode {
    let th = fail_on.unwrap_or(Severity::Critical);
    if findings.iter().any(|f| f.severity >= th && f.severity != Severity::Info) { ExitCode::from(1) } else { ExitCode::SUCCESS }
}

fn parse_fail_on(s: &Option<String>) -> Result<Option<Severity>> {
    match s {
        None => Ok(None),
        Some(v) => Severity::parse(v).map(Some).ok_or_else(|| anyhow::anyhow!("--fail-on không hợp lệ: {v}")),
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Scan { path, staged, offline, db, o } => {
            let rep = scan::scan_path(&path, &scan::ScanOptions { lang: o.lang, staged, offline, db, cache_dir: None })?;
            let fail_on = parse_fail_on(&o.fail_on)?.or(rep.config_fail_on);
            let r = report::from_scan(&rep, o.lang);
            emit(&r, &o)?;
            Ok(exit_for(&r.findings, fail_on))
        }
        Cmd::Web { url, verified, max_pages, show_requests, o } => {
            let res = web::run(&web::WebOptions { url, verified, lang: o.lang, max_pages })?;
            if show_requests {
                for e in &res.requests {
                    eprintln!("{} {} → {}", e.method, e.url, e.status.map(|s| s.to_string()).unwrap_or_else(|| "lỗi".into()));
                }
            }
            let r = web::to_report(res, &Config::default(), o.lang);
            emit(&r, &o)?;
            Ok(exit_for(&r.findings, parse_fail_on(&o.fail_on)?))
        }
        Cmd::Verify { url } => {
            let u = web::normalize_url(&url)?;
            match verify::verify(&u)? {
                verify::VerifyOutcome::DevHost => {
                    println!("{} là host trên máy dev (localhost/.test): không cần xác minh.", u.host_str().unwrap_or(""));
                }
                verify::VerifyOutcome::Verified { until } => {
                    println!(
                        "✅ Đã xác minh {}. Có hiệu lực tới {} (UTC, 24 giờ). Giờ có thể chạy: vibeguard web {} --verified",
                        verify::host_key(&u),
                        web::tls::ymd(until as i64),
                        u
                    );
                }
                verify::VerifyOutcome::Pending { file_url, code, reason } => {
                    println!("Để chứng minh bạn là chủ {}, tạo file sau trên website:\n", verify::host_key(&u));
                    println!("  URL:      {file_url}");
                    println!("  Nội dung: {code}\n");
                    println!("Rồi chạy lại: vibeguard verify {u}");
                    println!("(Lần kiểm vừa rồi: {reason}. Subdomain phải xác minh riêng. Xác minh qua DNS TXT chưa có ở bản dựng này.)");
                    return Ok(ExitCode::from(1));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Rules { lang } => {
            for r in ruledb::all() {
                println!("{} {:<26} {}", r.severity.icon(), r.id, r.title(lang));
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Explain { rule, lang } => {
            let Some(r) = ruledb::get(&rule) else {
                anyhow::bail!("không có luật {rule}; xem `vibeguard rules`");
            };
            println!("{} {} — {}\n", r.severity.icon(), r.id, r.title(lang));
            println!("{}:\n  {}\n", vibeguard::i18n::T::why(lang), r.why(lang));
            println!("{}:\n  {}", vibeguard::i18n::T::fix(lang), r.fix(lang));
            Ok(ExitCode::SUCCESS)
        }
    }
}
