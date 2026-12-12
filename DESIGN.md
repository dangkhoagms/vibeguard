# vibeguard v0.1 — Tài liệu thiết kế

> Trạng thái: bản nháp để chốt trước khi code · Cập nhật: 2026-12-12

vibeguard là **một repo gồm hai lớp**: một file chạy viết bằng Rust (động cơ) và một skill cho AI agent (bộ não), đóng gói chung thành plugin Claude Code. Động cơ chặn lỗi bảo mật ngay lúc AI đang viết code, quét được cả mã nguồn tải về (thư mục, file zip, bản dump `.sql`), và khám cấu hình server Linux, chạy ngay trên server hoặc từ xa qua SSH. Báo cáo viết bằng tiếng Việt, dễ hiểu với người không chuyên. Skill dùng kết quả của động cơ để AI kiểm lại, soi thêm lỗi logic và đề xuất bản sửa (mục 9).

---

## 1. Tổng quan

### Vấn đề
Người vibecode để AI viết phần lớn code và ít khi đọc lại. Các báo cáo năm 2026 cho thấy lỗi lặp lại ở cùng vài chỗ:

- Lộ API key: key nằm trong code frontend, trong biến `NEXT_PUBLIC_`/`VITE_`, hoặc `.env` bị commit.
- Supabase không bật RLS. Một báo cáo tháng 8/2026 ghi nhận 57% app Supabase cho người lạ đọc bảng.
- Plugin và theme WordPress do AI viết thiếu kiểm quyền, thiếu nonce, không dùng `$wpdb->prepare`.
- Gói npm/PyPI do AI bịa tên (slopsquatting), gói có `postinstall` độc.
- Deploy lên VPS rồi để lộ: database và Redis mở ra internet, `.git/` và `.env` tải được qua web, SSH cho đăng nhập root bằng mật khẩu.

### Người dùng
- Người làm app bằng Claude Code, Cursor, Lovable, Bolt.
- Chủ site WordPress nhờ AI viết plugin hoặc theme.
- Freelancer nhận site của khách, cần khám bảo mật nhanh trước khi bàn giao hoặc nhận bảo trì.
- Người tự quản VPS (một hoặc vài chục server), cần khám định kỳ mà không thuê sysadmin.

### Định vị
- **Lớp 1, luôn bật:** kết quả cố định, chạy offline, không tốn token, nhanh.
- **Lớp 2, rà soát sâu bằng AI:** các lỗi logic như IDOR, phân quyền, lọt dữ liệu giữa các công ty. Lớp này để cho skill AI như [vbsec](https://github.com/tanviet12/vbsec), vibeguard không làm lại.
- **Khác các hook hiện có** (Railgun, Agent Guard, claude-code-guardrails):
  - có luật riêng cho Supabase/Firebase và WordPress;
  - nhận đầu vào là mã nguồn tải về và file zip;
  - so file WordPress với checksum bản gốc;
  - khám luôn server đang chạy site, qua SSH;
  - báo cáo tiếng Việt.

### Mục tiêu v0.1
- Một lệnh cài, chạy trên macOS, Linux và Windows.
- Quét site WordPress khoảng 20.000 file trong dưới 30 giây trên laptop.
- Hook chặn trước khi file bị ghi hoặc lệnh bị chạy, mỗi lần kiểm dưới 100 ms.
- Khám một server Ubuntu/Debian/RHEL qua SSH trong dưới 60 giây, kể cả quét mã nguồn web trên đó.
- Mỗi lỗi có: mức độ, `file:dòng`, vì sao nguy hiểm, cách sửa.

### Ngoài phạm vi v0.1
Để sang các bản sau (mục 8): tự sửa code hoặc cấu hình server, server Windows, soi file cấu hình agent và MCP, phạm vi `--pr`/`--range`.

**Không bao giờ làm:**
- dò cổng tuỳ ý hay thử khai thác website (SQL injection, XSS, brute force). `vibeguard web` mức 1 chỉ tải những gì người truy cập bình thường thấy; mức 2 và `probe-auth` chỉ gửi một số ít request có kiểm soát tới site đã xác minh là của người dùng;
- giao diện đồ hoạ hay dashboard: vibeguard chỉ là công cụ dòng lệnh, chạy bằng lệnh hoặc script.

---

## 2. Cách dùng

### Đầu vào

| Đầu vào | Ví dụ | Ghi chú |
|---|---|---|
| Thư mục dự án | `vibeguard scan .` | Không cần git. Nếu có git thì tôn trọng `.gitignore`, nhưng vẫn kiểm file nhạy cảm bị commit |
| Mã nguồn tải về | `vibeguard scan ./site-backup` | Ví dụ site WordPress tải về qua FTP hoặc file backup của hosting |
| File zip | `vibeguard scan site.zip` | Giải nén vào thư mục tạm, chặn zip-slip, không chạy file nào |
| Dump database | `vibeguard scan ./site --db backup.sql` | Chỉ đọc file `.sql`, không kết nối database |
| Phần đã staged | `vibeguard scan --staged` | Dùng làm git pre-commit |
| Server, chạy tại chỗ | `vibeguard server` (trên server), hoặc `bash server_facts.sh > facts.txt` rồi `vibeguard server --facts facts.txt` | Khám cấu hình server và tự tìm thư mục web để quét |
| Server từ xa | `vibeguard server ssh://user@ip` | Dùng SSH sẵn có trên máy; quét mã nguồn trên server bằng `scan ssh://user@ip:/var/www/site` |
| Nhiều server | `vibeguard server --hosts hosts.txt` | Mỗi dòng một host (hoặc tên trong `~/.ssh/config`), gom chung một báo cáo |

### Lệnh CLI

```bash
vibeguard scan [PATH|ZIP] [--db FILE.sql] [--staged]
               [--json] [--fail-on critical|high|medium]
               [--offline] [--lang vi|en] [--out report.md]
vibeguard server [ssh://user@host[:port]] [--hosts FILE] [--sudo]
                 [--facts facts.txt] [--print-script]
                 [--public-url https://site.com] [--skip-web]
                 [--db-inspect[=app-env]] [--external-db-check]
vibeguard hook            # Claude Code gọi lệnh này (đọc JSON từ stdin)
vibeguard mcp             # chạy MCP server qua stdio
vibeguard init            # in đoạn cấu hình hook và MCP để người dùng tự dán vào
vibeguard scan . --focus auth   # chỉ chấm đăng ký/đăng nhập/phiên, in phiếu chấm
vibeguard probe-auth https://site --login /login   # thử trực tiếp form trên site của mình (mục 4.9)
vibeguard web https://site            # quét website từ bên ngoài, không cần mã nguồn (mục 4.10)
vibeguard web https://site --verified # mức 2, chỉ với site đã xác minh là của mình
vibeguard verify https://site         # sinh mã và kiểm file .well-known / DNS TXT (dùng chung cho web, probe-auth, server --public-url)
vibeguard rules           # liệt kê luật
vibeguard explain <RULE>  # giải thích một luật
```

- Mã thoát: `0` không có lỗi vượt ngưỡng, `1` có lỗi vượt `--fail-on`, `2` lỗi khi chạy.
- `vibeguard init` **chỉ in ra** đoạn cấu hình, không tự sửa `settings.json` của người dùng.
- `scan` cũng nhận `ssh://user@host:/path`: quét mã nguồn trên server mà không cần tải về tay.

### Quét server
**Rust chấm, bash thu thập.** Phần đọc trạng thái server là một script bash chỉ đọc, `server_facts.sh`, nhúng sẵn trong binary. Động cơ Rust trên máy người dùng nhận kết quả rồi chấm bằng luật mục 4.6. Server **không cần cài hay chép gì**: không binary, không Python, không `jq`.

Có 2 chế độ chạy:
1. **Từ xa (mặc định):** `vibeguard server ssh://user@ip` gọi lệnh `ssh` của hệ thống, nên dùng lại key, agent, `~/.ssh/config` và jump host có sẵn. Script được đẩy qua stdin (`ssh host 'bash -s' < server_facts.sh`), chạy trong bộ nhớ, không ghi file nào lên server.
2. **Tại chỗ:** trên server có sẵn binary thì chạy `vibeguard server`. Nếu không có, chạy riêng script (`bash server_facts.sh > facts.txt`), mang file kết quả về máy rồi chấm bằng `vibeguard server --facts facts.txt`. Cách này hợp cho server không cho SSH từ ngoài vào.

**Quét mã nguồn trên server:** sau khi script tìm ra các thư mục web, động cơ kéo mã nguồn về thư mục tạm trên máy người dùng bằng `ssh host 'tar -cz -C <web-root> --exclude=uploads --exclude=node_modules --exclude=vendor .'`, rồi quét tại chỗ bằng các luật mục 4.1–4.5, 4.7, 4.8. Thư mục `uploads/` chỉ lấy danh sách file và đuôi file (để bắt `.php` lạ), không kéo nội dung. Quét xong thì xoá thư mục tạm. Dùng `--skip-web` để bỏ bước này.

**Quy ước của `server_facts.sh`:**
- Chỉ dùng bash 4+ và lệnh có sẵn trên bản cài tối thiểu: `ss`/`netstat`, `ps`, `stat`, `find`, `awk`, `grep`, `cat`, `openssl`, `docker` (nếu có), `apt`/`dnf` (chỉ để liệt kê). Lệnh nào không có thì bỏ qua và ghi `missing:<lệnh>`.
- **Danh sách lệnh cho phép cố định** trong script. Không lệnh nào ghi file, đổi cấu hình, cài gói hay khởi động lại dịch vụ. CI có bước kiểm tra script, gặp lệnh ngoài danh sách thì báo lỗi.
- Output dạng văn bản đơn giản, chia theo khối (`### listen`, `### sshd_config`, `### pg_hba`…). Rust parse thành `ServerFacts`, nên không cần `jq` trên server. Nội dung nhạy cảm (mật khẩu trong file cấu hình, `requirepass`, connection string) được **che ngay trong script** trước khi gửi về, chỉ giữ dạng "có / không có / độ dài".
- Chạy với `nice -n 19` và `ionice -c3`, mỗi lệnh có `timeout`, tổng thời gian tối đa 5 phút.
- `--db-inspect` cũng nằm trong script: chạy truy vấn chỉ đọc qua `mysql`/`psql`/`redis-cli` có sẵn trên server, theo đúng các ràng buộc ở mục 4.6.

Nguyên tắc:
- **Chỉ đọc.** Không cài gói, không sửa cấu hình, không khởi động lại dịch vụ. Lệnh sửa chỉ in trong báo cáo cho người dùng tự chạy.
- **`sudo` là tuỳ chọn.** Chỉ dùng khi có `--sudo` và `sudo -n` chạy được, tức là không hỏi mật khẩu; vibeguard không bao giờ nhận mật khẩu. Thiếu quyền thì báo cáo ghi rõ mục nào chưa kiểm được.
- **Kiểm từ bên ngoài chỉ với `--public-url`** do người dùng khai báo là site của mình. Chỉ gửi vài request GET tới các đường dẫn cố định (`/.git/HEAD`, `/.env`, `/wp-json/wp/v2/users`…), không dò cổng, không thử khai thác.
- **Thư mục web tự tìm** từ cấu hình nginx/apache (`root`, `DocumentRoot`), hoặc người dùng chỉ định bằng `--web-root`.

### Hook Claude Code
Đăng ký vào `PreToolUse` cho các tool `Write`, `Edit`, `MultiEdit` và `Bash`. Chi tiết ở mục 5.

### MCP server

| Tool | Đầu vào | Đầu ra |
|---|---|---|
| `scan_project` | `path`, `checks?`, `min_severity?` | Danh sách lỗi và điểm an toàn |
| `scan_text` | `text`, `filename` | Lỗi trong đoạn code AI vừa viết |
| `explain_finding` | `rule_id` | Giải thích, ví dụ code sai và code đúng |
| `check_package` | `ecosystem`, `name`, `version?` | Gói có tồn tại không, mới đăng bao lâu, có lỗ hổng không |
| `scan_server` | `target` (`local` hoặc `ssh://…`), `sudo?`, `public_url?` | Lỗi cấu hình server và lỗi trong mã nguồn web trên đó |
| `scan_url` | `url`, `verified?` | Kết quả khám website từ bên ngoài (mức 1, hoặc mức 2 nếu site đã xác minh) |

---

## 3. Kiến trúc

```mermaid
flowchart LR
  subgraph In[Đầu vào]
    A1[Thư mục]
    A2[File zip]
    A3[Dump .sql]
    A4[Hook JSON<br/>từ Claude Code]
    A5[MCP tools/call]
    A6[Server<br/>tại chỗ hoặc SSH]
  end
  A6 --> SV[server/*<br/>thu thập trạng thái]
  SV --> R
  SV --> W
  A2 --> X[extract.rs<br/>giải nén an toàn]
  A1 --> W[walk.rs<br/>duyệt file song song]
  X --> W
  W --> D[detect.rs<br/>nhận nền tảng + phiên bản]
  D --> C[wp_checksum.rs<br/>bỏ qua file lõi gốc]
  C --> R[Bộ luật<br/>rules/*]
  A3 --> S[sqldump.rs]
  S --> R
  A4 --> H[hook.rs]
  H --> R
  A5 --> M[mcp.rs]
  M --> R
  R --> F[Finding]
  F --> O[report.rs<br/>text / md / json]
  D --> P[deps.rs<br/>OSV + kho WP]
  P --> F
```

### Module

```
vibeguard/
├── Cargo.toml
├── src/
│   ├── main.rs          # phân lệnh CLI
│   ├── lib.rs
│   ├── finding.rs       # Finding, Severity, điểm an toàn
│   ├── walk.rs          # duyệt file (crate ignore), bỏ node_modules/vendor/dist
│   ├── extract.rs       # giải nén zip an toàn
│   ├── detect.rs        # nhận nền tảng + phiên bản theo từng thư mục con (monorepo) — mục 4.7
│   ├── auth/            # tìm luồng đăng ký/đăng nhập/reset/OTP, chấm theo chuẩn (mục 4.8)
│   │   ├── live.rs      # probe-auth: xác minh chủ site, ngân sách request, các phép thử (mục 4.9)
│   │   └── formparse.rs # đọc HTML tìm form, trường CSRF
│   ├── stacks/          # luật riêng từng nền tảng: nextjs.rs, laravel.rs, django.rs, express.rs...
│   ├── rules/
│   │   ├── mod.rs       # trait Rule, bảng luật
│   │   ├── secrets.rs
│   │   ├── supabase.rs
│   │   ├── firebase.rs
│   │   ├── code.rs      # JS/TS/Python/PHP chung
│   │   └── wordpress.rs
│   ├── wp_checksum.rs   # so file với checksum của wordpress.org
│   ├── sqldump.rs       # đọc dump WordPress
│   ├── deps.rs          # đọc lockfile, tra OSV, kho lỗ hổng WP
│   ├── pkgcheck.rs      # kiểm gói khi cài (slopsquatting, postinstall)
│   ├── server/
│   │   ├── server_facts.sh  # BASH chỉ đọc, nhúng vào binary (include_str!); chạy trên server
│   │   ├── transport.rs     # chạy script tại chỗ hoặc qua `ssh … 'bash -s'`; kéo mã nguồn qua tar
│   │   ├── facts.rs         # parse output của script → struct ServerFacts
│   │   ├── nginx.rs         # hiểu cấu hình nginx/apache: root, autoindex, location, proxy_pass
│   │   ├── dbconf.rs        # hiểu my.cnf, postgresql.conf, pg_hba.conf, mongod.conf, redis.conf
│   │   └── external.rs      # kiểm từ bên ngoài với --public-url, --external-db-check
│   ├── web/                 # vibeguard web (mục 4.10)
│   │   ├── crawl.rs         # tải trang + JS/CSS cùng domain, ngân sách request, robots.txt
│   │   ├── tls.rs           # chứng chỉ, phiên bản TLS, HSTS
│   │   ├── headers.rs       # header bảo mật, cookie
│   │   ├── fingerprint.rs   # nhận nền tảng + phiên bản từ HTML, header, đường dẫn tài nguyên
│   │   ├── jsscan.rs        # tìm secret, endpoint, source map trong bundle JS
│   │   └── verified.rs      # các kiểm tra mức 2 (chỉ chạy sau verify)
│   ├── verify.rs            # xác minh chủ site, dùng chung cho web/probe-auth/server
│   ├── rules/server.rs      # luật mục 4.6 chạy trên ServerFacts
│   ├── hook.rs
│   ├── mcp.rs           # JSON-RPC qua stdio, cùng kiểu với phusa
│   ├── report.rs
│   └── i18n.rs          # câu chữ vi/en
├── rules-data/          # mẫu regex và danh sách dạng TOML, nhúng vào binary
└── tests/fixtures/      # dự án mẫu cài sẵn lỗi và bẫy an toàn
```

### Luồng quét
1. **Chuẩn bị:** nếu đầu vào là zip thì giải nén vào thư mục tạm.
2. **Duyệt file song song** (rayon), bỏ qua file nhị phân và file lớn hơn 2 MB, ngoại trừ `.sql`.
3. **Nhận nền tảng và phiên bản** (mục 4.7) cho từng thư mục con, để chỉ bật luật và nguồn lỗ hổng phù hợp với nền tảng đó.
4. **WordPress:** đọc `wp-includes/version.php`, so từng file lõi với checksum. File giống hệt bản gốc thì bỏ qua. File bị sửa hoặc file lạ trong lõi thì ghi thành lỗi.
5. **Chạy luật** trên từng file. Mỗi luật khai đuôi file và loại dự án mà nó áp dụng.
6. **Kiểm thư viện:** tra OSV và kho lỗ hổng WordPress. Bỏ bước này nếu có `--offline`.
7. **Gộp và lọc lỗi trùng**, đọc lệnh bỏ qua trong file `.vibeguard.toml`, tính điểm, xuất báo cáo.

### Định dạng Finding

```rust
struct Finding {
    rule_id: &'static str,      // "WP-SQLI-NO-PREPARE"
    severity: Severity,         // Critical | High | Medium | Low | Info
    category: Category,         // Secret | Supabase | Firebase | Code | WordPress | Dependency | Malware
    file: PathBuf,
    line: Option<u32>,
    snippet: String,            // đã che secret: "sk-ant-…a1F3"
    title_vi: String,
    why_vi: String,             // vì sao nguy hiểm, 1–2 câu
    fix_vi: String,             // cách sửa cụ thể
    confidence: Confidence,     // High | Medium (Medium = cần người xem lại)
}
```

### Thư viện Rust dự kiến
Thu thập trạng thái server tách riêng khỏi luật: `server_facts.sh` chỉ đọc và in ra văn bản, `facts.rs` parse thành `ServerFacts`. Luật `rules/server.rs` chạy trên `ServerFacts`, nên test được bằng output mẫu của script mà không cần server thật.

`ignore` (duyệt file theo `.gitignore`), `regex`, `rayon`, `serde`/`serde_json`, `toml`, `zip`, `sha2`/`md-5` (checksum WordPress dùng md5), `ureq` (HTTP, chỉ dùng khi không bật `--offline`), `base64` (đọc payload JWT), `scraper` (đọc HTML form), cookie jar cho `ureq`.

---

## 4. Bộ luật v0.1

Mức độ: 🔴 Critical · 🟠 High · 🟡 Medium · ⚪ Low

### 4.1 Lộ key / secret

| ID | Mức | Bắt gì |
|---|---|---|
| `SECRET-PROVIDER-KEY` | 🔴 | Key của OpenAI, Anthropic, AWS, Stripe `sk_live_`, GitHub, Google `AIza`, Slack, SendGrid, Twilio… |
| `SECRET-PRIVATE-KEY` | 🔴 | Khối `-----BEGIN … PRIVATE KEY-----` |
| `SECRET-PUBLIC-ENV` | 🔴 | Biến `NEXT_PUBLIC_*`, `VITE_*`, `EXPO_PUBLIC_*` mà tên hoặc giá trị giống secret (`SECRET`, `SERVICE_ROLE`, `sk_`…) |
| `SECRET-ENV-COMMITTED` | 🟠 | `.env*` bị git theo dõi hoặc thiếu trong `.gitignore` (trừ `.env.example`) |
| `SECRET-HARDCODED-PASSWORD` | 🟠 | `password = "…"` hoặc chuỗi kết nối DB có mật khẩu |
| `SECRET-HIGH-ENTROPY` | 🟡 | Chuỗi có độ ngẫu nhiên cao gán vào biến tên `key/token/secret`. Đặt confidence Medium |

### 4.2 Supabase / Firebase

| ID | Mức | Bắt gì |
|---|---|---|
| `SUPA-SERVICE-ROLE-CLIENT` | 🔴 | JWT có `role: service_role` (đọc payload) nằm trong code client hoặc biến public |
| `SUPA-RLS-DISABLED` | 🔴 | Migration có `CREATE TABLE` trong schema `public` mà không có `ENABLE ROW LEVEL SECURITY` |
| `SUPA-RLS-NO-POLICY` | 🟠 | Đã bật RLS nhưng bảng không có policy nào. Trông an toàn nhưng app không chạy, và người ta hay "sửa" bằng cách tắt RLS |
| `SUPA-POLICY-TRUE` | 🟠 | Policy `USING (true)` / `WITH CHECK (true)` cho `anon` hoặc `public` trên bảng ghi được |
| `SUPA-RPC-DEFINER` | 🟠 | Hàm `SECURITY DEFINER` trong `public` mà không `REVOKE EXECUTE … FROM anon`, hoặc thiếu `SET search_path` |
| `FIREBASE-RULES-OPEN` | 🔴 | `allow read, write: if true;`, `.read: true`, `.write: true` trong `firestore.rules`, `database.rules.json`, `storage.rules` |

Lưu ý: anon key của Supabase được phép công khai, **không** báo lỗi. Chỉ báo `service_role`.

### 4.3 Lỗi code phổ biến (JS/TS, Python, PHP chung)

| ID | Mức | Bắt gì |
|---|---|---|
| `CODE-SQLI-CONCAT` | 🟠 | Câu SQL nối chuỗi hoặc template `${}` / f-string / `.` có biến, đưa vào `query/execute/raw` |
| `CODE-EVAL` | 🟠 | `eval(`, `new Function(`, `exec(` của Python với biến |
| `CODE-CMD-INJECTION` | 🟠 | `child_process.exec` có template, `subprocess(..., shell=True)` có biến, `system/shell_exec` trong PHP |
| `CODE-XSS-SINK` | 🟡 | `dangerouslySetInnerHTML`, `innerHTML =`, `v-html` với biến |
| `CODE-CORS-WILDCARD` | 🟡 | `origin: '*'` kèm `credentials: true`, hoặc header `Access-Control-Allow-Origin: *` trên API có đăng nhập |
| `CODE-TLS-OFF` | 🟠 | `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False`, `rejectUnauthorized: false` |
| `CODE-JWT-NOVERIFY` | 🔴 | `jwt.decode(` dùng để xác thực mà không có `verify`, hoặc `algorithms` chứa `none` |
| `CODE-WEAK-HASH` | 🟡 | Băm mật khẩu bằng `md5` hoặc `sha1` |

Các luật trong nhóm này dò theo mẫu, chưa lần theo dữ liệu. Lỗi chỉ đặt confidence High khi biến đến từ input người dùng trong cùng hàm; còn lại đặt Medium. Danh sách "input người dùng" lấy theo nền tảng đã nhận diện, ví dụ `req.body` (Express), `$request->input()` (Laravel), `request.POST` (Django), `searchParams` (Next.js) — xem mục 4.7.

### 4.4 WordPress

Chỉ bật khi nhận ra dự án WordPress, plugin hoặc theme (có header `Plugin Name:` / `Theme Name:` hoặc có `wp-config.php`).

**Code plugin/theme**

| ID | Mức | Bắt gì |
|---|---|---|
| `WP-SQLI-NO-PREPARE` | 🔴 | `$wpdb->query/get_results/get_var/get_row` có biến hoặc `$_GET/$_POST` mà không qua `$wpdb->prepare` |
| `WP-AJAX-NOPRIV-WRITE` | 🔴 | `wp_ajax_nopriv_*` trỏ tới hàm có ghi, xoá dữ liệu (`$wpdb->insert/update/delete`, `update_option`, `wp_insert_*`, `wp_delete_*`) |
| `WP-REST-OPEN` | 🔴 | `register_rest_route` thiếu `permission_callback` hoặc để `__return_true` trên route ghi (POST/PUT/DELETE) |
| `WP-NO-CAP-CHECK` | 🟠 | Hàm xử lý `admin_post_*`, `wp_ajax_*` hoặc trang admin ghi dữ liệu mà không gọi `current_user_can` |
| `WP-NO-NONCE` | 🟠 | Xử lý `$_POST` mà không có `check_admin_referer` / `check_ajax_referer` / `wp_verify_nonce` |
| `WP-XSS-UNESCAPED` | 🟡 | `echo $_GET/$_POST/$_REQUEST`, hoặc `echo` biến lấy từ `get_option`/meta mà không qua `esc_html/esc_attr/esc_url/wp_kses` |
| `WP-UNSAFE-UPLOAD` | 🟠 | `move_uploaded_file` thay cho `wp_handle_upload`, không kiểm loại file |
| `WP-UNSERIALIZE-INPUT` | 🔴 | `unserialize`/`maybe_unserialize` trên input người dùng |
| `WP-EXTRACT-INPUT` | 🟠 | `extract($_POST/$_GET/$_REQUEST)` |
| `WP-FILE-INCLUDE` | 🔴 | `include/require` có `$_GET/$_POST` |

**Cấu hình site**

| ID | Mức | Bắt gì |
|---|---|---|
| `WP-CONFIG-COMMITTED` | 🔴 | `wp-config.php` bị git theo dõi |
| `WP-DEBUG-ON` | 🟡 | `WP_DEBUG` = true mà không có `WP_DEBUG_DISPLAY` = false |
| `WP-DEBUG-LOG-PUBLIC` | 🟠 | Có `wp-content/debug.log` |
| `WP-FILE-EDIT-ON` | ⚪ | Thiếu `DISALLOW_FILE_EDIT` |
| `WP-BACKUP-IN-WEBROOT` | 🟠 | File `.sql`, `.zip`, `.tar.gz`, `.bak` nằm trong thư mục web |
| `WP-DEFAULT-SALTS` | 🟠 | Salt vẫn là `put your unique phrase here` |

**Toàn vẹn và mã độc**

| ID | Mức | Bắt gì |
|---|---|---|
| `WP-CORE-MODIFIED` | 🔴 | File lõi khác checksum bản gốc của đúng phiên bản |
| `WP-CORE-UNKNOWN-FILE` | 🟠 | File lạ trong `wp-admin/` hoặc `wp-includes/` |
| `WP-PLUGIN-MODIFIED` | 🟠 | File plugin từ wordpress.org khác checksum của phiên bản đó |
| `WP-PHP-IN-UPLOADS` | 🔴 | File `.php`, `.phtml`, `.phar` trong `wp-content/uploads/` |
| `MAL-OBFUSCATED-EVAL` | 🔴 | `eval(base64_decode/gzinflate/str_rot13/gzuncompress(…))`, `assert($_…)`, `preg_replace` với `/e` |
| `MAL-WEBSHELL-SIG` | 🔴 | Dấu hiệu webshell phổ biến: `$_POST[...]($_POST[...])`, chuỗi base64 dài trên 5 KB trong file PHP |

**Dump database** (khi có `--db`)

| ID | Mức | Bắt gì |
|---|---|---|
| `WPDB-ADMIN-LIST` | ℹ️ | Liệt kê tất cả user admin kèm ngày tạo để người dùng tự xác nhận |
| `WPDB-SITEURL-MISMATCH` | 🟠 | `siteurl` và `home` khác nhau hoặc trỏ sang domain lạ |
| `WPDB-INJECTED-SCRIPT` | 🔴 | `<script src=` lạ, `eval(`, `atob(` trong `wp_posts.post_content` hoặc `wp_options` |
| `WPDB-ACTIVE-PLUGIN-MISSING` | 🟡 | `active_plugins` có plugin không có trong mã nguồn |

### 4.5 Thư viện có lỗ hổng

| ID | Mức | Bắt gì |
|---|---|---|
| `DEP-VULNERABLE` | theo CVSS | Tra [OSV.dev](https://osv.dev) theo lô với `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements.txt`, `poetry.lock`, `Cargo.lock`, `composer.lock` |
| `DEP-MUST-PATCH` | 🔴 | Danh sách "phải vá ngay" nhúng sẵn trong binary, cho các framework vibecode hay dùng (ví dụ Next.js dưới 15.5.18 / 16.2.6 bị vượt middleware, CVE-2026-44575) |
| `WP-PLUGIN-VULNERABLE` | theo CVSS | Đọc header `Version:` của plugin/theme, tra kho lỗ hổng WordPress |
| `WP-CORE-OUTDATED` | 🟠 | Phiên bản WordPress cũ hơn bản đang được hỗ trợ |

Nguồn dữ liệu lỗ hổng WordPress còn để ngỏ: WPScan, Wordfence Intelligence hoặc Patchstack. Phải đọc điều khoản API trước khi chọn (xem mục 8).

**Quyền riêng tư:** khi tra cứu, vibeguard chỉ gửi tên gói kèm phiên bản và không bao giờ gửi mã nguồn. Có `--offline` để tắt hoàn toàn việc gọi mạng.

### 4.6 Server Linux

Bật khi chạy `vibeguard server`. Áp dụng cho Ubuntu, Debian và họ RHEL (Rocky, Alma, CentOS Stream).

**Dịch vụ mở ra internet**

| ID | Mức | Bắt gì |
|---|---|---|
| `SRV-DB-PUBLIC` | 🔴 | Bất kỳ database nào lắng nghe trên `0.0.0.0`/`::` mà firewall không chặn. Chi tiết từng loại database ở phần **Database và truy cập từ xa** bên dưới |
| `SRV-DOCKER-PORT-BYPASS` | 🟠 | Container publish cổng ra `0.0.0.0` trong khi người dùng tưởng `ufw` đã chặn (Docker tự chèn luật iptables, vượt qua `ufw`) |
| `SRV-DOCKER-SOCKET` | 🔴 | `docker.sock` mount vào container, hoặc Docker API mở trên TCP 2375 |
| `SRV-ADMIN-PANEL-PUBLIC` | 🟠 | phpMyAdmin, Adminer, panel quản trị lắng nghe công khai |
| `SRV-NO-FIREWALL` | 🟡 | Không có `ufw`/`firewalld`/nftables nào đang bật |

**Database và truy cập từ xa**

Đây là chỗ vibecoder hay sai nhất khi tự cài database lên VPS: mở cổng ra internet để "kết nối từ máy nhà cho tiện", tạo user `'root'@'%'`, sửa `pg_hba.conf` thành `trust` cho dễ, hoặc chạy `docker run -p 6379:6379 redis`. vibeguard khám theo 4 lớp cho từng database tìm thấy (qua tiến trình, cổng đang lắng nghe, file cấu hình, container Docker):

1. **Lắng nghe ở đâu:** `127.0.0.1`, mạng nội bộ hay `0.0.0.0`.
2. **Firewall có chặn không:** `ufw`/`firewalld`/nftables, kèm trường hợp Docker tự mở cổng vượt qua `ufw`.
3. **Xác thực:** có bắt mật khẩu không, user nào được vào từ xa, có user mặc định hay mật khẩu rỗng không.
4. **Mã hoá và quyền:** có TLS không, user của app có quyền quá rộng không.

Ba lớp đầu chỉ cần đọc file cấu hình và trạng thái cổng. Lớp 4 và danh sách user cần đọc từ bên trong database, nên chỉ chạy khi có `--db-inspect` (mục "Đọc từ bên trong database" bên dưới).

| Database | ID | Mức | Bắt gì |
|---|---|---|---|
| MySQL / MariaDB | `DB-MYSQL-BIND-ALL` | 🟠 | `bind-address = 0.0.0.0` hoặc bị comment mất (MariaDB cũ mặc định nghe mọi địa chỉ) |
| | `DB-MYSQL-REMOTE-ROOT` | 🔴 | User `root` (hoặc user có quyền `ALL PRIVILEGES`/`SUPER`) với host `'%'` hay IP công khai |
| | `DB-MYSQL-ANY-HOST` | 🟠 | User của app có host `'%'` thay vì `localhost` hoặc IP cụ thể của máy app |
| | `DB-MYSQL-EMPTY-PASS` | 🔴 | User có mật khẩu rỗng, hoặc còn user ẩn danh `''@'%'` |
| | `DB-MYSQL-SKIP-GRANT` | 🔴 | `skip-grant-tables` trong cấu hình: ai vào cũng được, không cần mật khẩu |
| | `DB-MYSQL-NO-TLS` | 🟡 | Nghe ra ngoài mà không bật `require_secure_transport` |
| | `DB-MYSQL-LOCAL-INFILE` | 🟡 | `local_infile = ON` |
| | `DB-MYSQL-APP-FILE-PRIV` | 🟠 | User của app có quyền `FILE`, `SUPER`, `GRANT OPTION` |
| PostgreSQL | `DB-PG-LISTEN-ALL` | 🟠 | `listen_addresses = '*'` trong `postgresql.conf` |
| | `DB-PG-HBA-TRUST` | 🔴 | `pg_hba.conf` có dòng `host … trust` (vào không cần mật khẩu), nhất là với `0.0.0.0/0` |
| | `DB-PG-HBA-ANYWHERE` | 🟠 | `host all all 0.0.0.0/0` hoặc `::/0` dù có mật khẩu |
| | `DB-PG-HBA-MD5` | ⚪ | Còn dùng `md5` thay vì `scram-sha-256` |
| | `DB-PG-NO-SSL` | 🟡 | Nghe ra ngoài mà `ssl = off`, hoặc `pg_hba` dùng `host` thay vì `hostssl` |
| | `DB-PG-APP-SUPERUSER` | 🟠 | App kết nối bằng `postgres` hoặc user có quyền superuser |
| MongoDB | `DB-MONGO-BIND-ALL` | 🟠 | `net.bindIp: 0.0.0.0` hoặc `bindIpAll: true` |
| | `DB-MONGO-NO-AUTH` | 🔴 | Không có `security.authorization: enabled`. Kiểu cấu hình này là nạn nhân chính của các đợt xoá DB đòi tiền chuộc |
| | `DB-MONGO-NO-TLS` | 🟡 | Nghe ra ngoài mà không bật `net.tls.mode: requireTLS` |
| Redis / Valkey | `DB-REDIS-BIND-ALL` | 🟠 | `bind 0.0.0.0` / `bind * -::*`, hoặc không có dòng `bind` |
| | `DB-REDIS-NO-AUTH` | 🔴 | Không có `requirepass`, và user `default` của ACL không có mật khẩu (`nopass`) |
| | `DB-REDIS-PROTECTED-OFF` | 🔴 | `protected-mode no` khi đang nghe ra ngoài |
| | `DB-REDIS-DANGEROUS-CMD` | 🟡 | Không đổi tên hoặc chặn `CONFIG`, `FLUSHALL`, `MODULE`, `DEBUG`. Kẻ tấn công dùng `CONFIG SET dir` để ghi file SSH key hay cron |
| Elasticsearch / OpenSearch | `DB-ES-NO-SECURITY` | 🔴 | `xpack.security.enabled: false` hoặc plugin security bị tắt, trong khi `network.host` không phải localhost |
| Memcached | `DB-MEMCACHED-PUBLIC` | 🟠 | Nghe ra ngoài (`-l 0.0.0.0`), nhất là bật UDP (`-U` khác 0), có thể bị lợi dụng để khuếch đại tấn công DDoS |
| ClickHouse | `DB-CLICKHOUSE-DEFAULT` | 🔴 | User `default` không có mật khẩu và `listen_host` là `::` hoặc `0.0.0.0` |
| Docker (mọi DB) | `DB-DOCKER-PUBLISHED` | 🔴 | Container database publish cổng dạng `-p 3306:3306` (tức là ra `0.0.0.0`) thay vì `127.0.0.1:3306:3306` |
| | `DB-DOCKER-TRUST-ENV` | 🔴 | `POSTGRES_HOST_AUTH_METHOD=trust`, `MYSQL_ALLOW_EMPTY_PASSWORD=yes`, `MONGO_INITDB_ROOT_PASSWORD` bỏ trống, trong `docker-compose.yml` hay `docker inspect` |
| | `DB-DOCKER-WEAK-ENV` | 🟠 | Mật khẩu root trong biến môi trường là giá trị mẫu: `root`, `password`, `123456`, `secret`, trùng tên user (chỉ so với danh sách giá trị mẫu, không thử đăng nhập) |
| Công cụ quản trị | `DB-ADMIN-UI-PUBLIC` | 🔴 | phpMyAdmin, Adminer, pgAdmin, mongo-express, RedisInsight mở công khai không có lớp đăng nhập phía trước (basic auth, IP allowlist, VPN) |
| | `DB-ADMIN-UI-DEFAULT` | 🔴 | mongo-express còn `admin:pass`, Adminer cho phép login server tuỳ ý |
| Sao lưu và mật khẩu | `DB-BACKUP-READABLE` | 🟠 | File dump `.sql`, `.dump`, `.gz` trong `/tmp`, `/var/www`, thư mục home mà mọi user đọc được |
| | `DB-PASS-IN-CRON` | 🟠 | Lệnh cron `mysqldump -p<mật khẩu>` / `PGPASSWORD=` viết thẳng trong dòng lệnh (lộ qua `ps` và lịch sử shell) |
| | `DB-CRED-FILE-PERM` | 🟠 | `~/.my.cnf`, `~/.pgpass`, `.env` có mật khẩu DB mà quyền khác `600` |
| | `DB-SAME-PASS-ROOT` | 🟡 | App và tài khoản quản trị dùng chung một mật khẩu (chỉ so trong các file cấu hình vibeguard đọc được) |

**Đọc từ bên trong database (`--db-inspect`)**

Danh sách user, host được phép và quyền chỉ đọc được từ bên trong database. vibeguard chỉ làm việc này khi người dùng bật `--db-inspect`, và chỉ dùng cách đăng nhập **đã có sẵn trên server**, không thử đoán mật khẩu:
- MySQL/MariaDB: socket nội bộ với `auth_socket`/`unix_socket` (khi chạy bằng root), hoặc `~/.my.cnf` có sẵn.
- PostgreSQL: `sudo -u postgres psql` qua socket (peer auth).
- MongoDB / Redis: chuỗi kết nối người dùng truyền vào, hoặc đọc từ `.env` của app khi người dùng cho phép (`--db-inspect=app-env`).

Câu lệnh chỉ đọc, ví dụ `SELECT user, host, plugin FROM mysql.user`, `SHOW GRANTS`, `SELECT rolname, rolsuper FROM pg_roles`, `ACL LIST`. Chạy trong phiên chỉ đọc (`SET SESSION TRANSACTION READ ONLY`, `default_transaction_read_only`). Không đăng nhập được thì báo cáo ghi "chưa kiểm được" kèm lý do.

**Kiểm từ bên ngoài (`--external-db-check`)**

Chỉ dùng với host người dùng khai báo là của mình. vibeguard thử mở kết nối TCP tới đúng các cổng database đã tìm thấy trên server, để biết cổng có **thật sự** lọt ra internet không (nhiều VPS còn có firewall của nhà cung cấp mà nhìn từ bên trong server không thấy). Chỉ mở rồi đóng kết nối, không gửi lệnh đăng nhập. Lệnh này phải chạy từ một máy **bên ngoài** server, thường là máy của người dùng.

**Cách sửa gợi ý trong báo cáo:** mặc định cho database chỉ nghe `127.0.0.1`. Khi cần quản trị từ xa thì dùng SSH tunnel (`ssh -L 5432:127.0.0.1:5432 user@server`), WireGuard/Tailscale, hoặc mở firewall chỉ cho IP cụ thể, kèm TLS. Mỗi luật có lệnh sửa cụ thể theo đúng bản phân phối và database, nhưng vibeguard chỉ in ra chứ không tự chạy.

**SSH**

| ID | Mức | Bắt gì |
|---|---|---|
| `SRV-SSH-ROOT-LOGIN` | 🟠 | `PermitRootLogin yes` |
| `SRV-SSH-PASSWORD` | 🟠 | `PasswordAuthentication yes` |
| `SRV-SSH-NO-BRUTEFORCE-GUARD` | 🟡 | Không có fail2ban/sshguard/CrowdSec, trong khi SSH nhận mật khẩu |
| `SRV-SSH-UNKNOWN-KEY` | ℹ️ | Liệt kê mọi key trong `authorized_keys` (kèm comment, ngày sửa file) để người dùng tự xác nhận |

**Web server**

| ID | Mức | Bắt gì |
|---|---|---|
| `SRV-WEB-GIT-EXPOSED` | 🔴 | Có `.git/` trong thư mục web mà cấu hình không chặn (kiểm thêm `GET /.git/HEAD` nếu có `--public-url`) |
| `SRV-WEB-ENV-EXPOSED` | 🔴 | Có `.env` trong thư mục web và tải được |
| `SRV-WEB-AUTOINDEX` | 🟡 | `autoindex on` (nginx) hoặc `Options Indexes` (apache) |
| `SRV-WEB-PHP-IN-UPLOADS` | 🟠 | Thư mục `uploads/` vẫn cho chạy PHP |
| `SRV-WEB-NO-HTTPS` | 🟠 | Site chỉ có HTTP, hoặc không chuyển hướng HTTP sang HTTPS |
| `SRV-TLS-EXPIRING` | 🟡 | Chứng chỉ hết hạn trong vòng 14 ngày, hoặc đã hết hạn |
| `SRV-WEB-RUN-AS-ROOT` | 🟠 | Tiến trình PHP-FPM hoặc Node của site chạy bằng root |

**Quyền file và người dùng**

| ID | Mức | Bắt gì |
|---|---|---|
| `SRV-PERM-WORLD-WRITABLE` | 🟠 | Thư mục web có quyền 777 hoặc file ai cũng ghi được |
| `SRV-PERM-SECRET-READABLE` | 🟠 | `.env`, `wp-config.php` đọc được bởi mọi user (quyền `o+r`) |
| `SRV-USER-UID0` | 🔴 | User khác root có UID 0 |
| `SRV-USER-NOPASSWD-SUDO` | 🟡 | User có `NOPASSWD: ALL` trong sudoers |

**Dấu hiệu bị xâm nhập**

| ID | Mức | Bắt gì |
|---|---|---|
| `SRV-CRON-SUSPICIOUS` | 🔴 | Cron hoặc systemd timer chạy `curl/wget … \| sh`, chạy file trong `/tmp`, `/dev/shm`, chuỗi base64 |
| `SRV-PROC-MINER` | 🔴 | Tiến trình tên giống miner (`xmrig`…), hoặc chạy từ `/tmp`/`/dev/shm`, hoặc có file thực thi đã bị xoá mà vẫn đang chạy |
| `SRV-WEB-RECENT-PHP` | 🟡 | File PHP trong thư mục web bị sửa trong 7 ngày qua, ngoài các lần cập nhật plugin/theme |
| `SRV-SUID-UNUSUAL` | 🟠 | File SUID nằm ngoài danh sách chuẩn của bản phân phối |

**Bản vá và phiên bản**

| ID | Mức | Bắt gì |
|---|---|---|
| `SRV-OS-EOL` | 🟠 | Hệ điều hành đã hết hỗ trợ, ví dụ Ubuntu 18.04 hay CentOS 7 |
| `SRV-RUNTIME-EOL` | 🟠 | PHP, Node, Python đã hết hỗ trợ |
| `SRV-SECURITY-UPDATES` | 🟡 | Còn bản cập nhật bảo mật chưa cài (đọc danh sách từ `apt`/`dnf`, không chạy cập nhật) |
| `SRV-NO-AUTO-UPDATES` | ⚪ | Chưa bật `unattended-upgrades`/`dnf-automatic` |

Sau phần cấu hình, vibeguard tự quét mã nguồn trong từng thư mục web tìm được bằng các luật ở mục 4.1–4.5 và 4.7 (bỏ qua nếu có `--skip-web`). Nền tảng của từng site được nhận diện thêm từ phía server: `proxy_pass` của nginx trỏ tới cổng nào, tiến trình nào đang giữ cổng đó (`node`, `php-fpm`, `gunicorn`, `uvicorn`, `puma`, `java`, `dotnet`), image Docker đang chạy.


### 4.7 Theo từng nền tảng web

Mỗi nền tảng có lỗi đặc trưng riêng: lỗi nguy hiểm nhất của Flask (`debug=True` → chạy code từ xa) không tồn tại ở Laravel, còn `$guarded = []` của Laravel không có nghĩa gì với Django. Vì vậy vibeguard **nhận diện nền tảng trước**, rồi chỉ bật đúng luật, đúng danh sách "input người dùng" để chấm confidence, và tra đúng kho lỗ hổng theo phiên bản.

#### Nhận diện nền tảng

Nhận diện theo từng thư mục con, nên một monorepo có cả frontend Next.js và backend Laravel được áp đúng luật cho từng phần. Phiên bản lấy từ lockfile trước, file khai báo sau.

| Nền tảng | Căn cứ nhận diện | Nguồn phiên bản |
|---|---|---|
| Next.js | `next` trong `package.json`, `next.config.*`, thư mục `app/` hoặc `pages/` | lockfile npm/pnpm/yarn |
| React SPA (Vite, CRA) | `vite` + `react`, hoặc `react-scripts` | lockfile |
| Nuxt / Vue | `nuxt` hoặc `vue` + `vite` | lockfile |
| SvelteKit | `@sveltejs/kit` | lockfile |
| Express / Fastify | `express`, `fastify` | lockfile |
| NestJS | `@nestjs/core` | lockfile |
| Laravel | `artisan`, `laravel/framework` trong `composer.json` | `composer.lock` |
| PHP thuần | file `.php` có `$_GET/$_POST`, không có framework | phiên bản PHP lấy từ server nếu có |
| WordPress | `wp-config.php`, `wp-includes/version.php`, header `Plugin Name:` / `Theme Name:` | `version.php`, header `Version:` |
| Django | `manage.py`, `settings.py` có `INSTALLED_APPS` | `requirements.txt`, `poetry.lock`, `uv.lock` |
| Flask | `from flask import` | như trên |
| FastAPI | `from fastapi import` | như trên |
| Ruby on Rails | `Gemfile` có `rails`, `config/routes.rb` | `Gemfile.lock` |
| Spring Boot | `spring-boot` trong `pom.xml` / `build.gradle` | file build |
| ASP.NET Core | `*.csproj` có `Microsoft.AspNetCore`, `Program.cs` | `*.csproj`, `packages.lock.json` |
| Go (Gin, Echo, Fiber, net/http) | `go.mod` có `gin-gonic/gin`, `labstack/echo`, `gofiber/fiber` | `go.mod`, `go.sum` |
| Supabase / Firebase | `supabase/`, `@supabase/supabase-js`; `firebase.json`, `firestore.rules` | lockfile (luật ở mục 4.2) |
| Site tĩnh | chỉ có HTML/CSS/JS, `vercel.json`, `netlify.toml`, `_headers` | — |

Nhận diện thêm khi khám server (mục 4.6), và khi có `--public-url` thì đọc header `X-Powered-By`, `Server`, cookie (`laravel_session`, `csrftoken`, `JSESSIONID`…) để đối chiếu.

#### Chọn lỗ hổng theo nền tảng và phiên bản

1. **Luật riêng** của nền tảng (các bảng bên dưới) được bật thêm vào luật chung 4.1–4.3.
2. **Input người dùng** theo nền tảng quyết định confidence: chỉ báo High khi dữ liệu đi từ nguồn này tới chỗ nguy hiểm trong cùng hàm.
3. **Lỗ hổng theo phiên bản:** phiên bản framework tra OSV (npm, Packagist, PyPI, RubyGems, Maven, NuGet, Go), cộng danh sách "phải vá ngay" `DEP-MUST-PATCH`, chỉ hiện những lỗ hổng ảnh hưởng đúng phiên bản đang dùng.
4. **Cách sửa** viết theo đúng nền tảng: báo SQL injection ở Laravel thì gợi ý `where('col', $value)` hoặc binding `?`, ở Django thì gợi ý `params=[...]`, không đưa câu trả lời chung chung.

| Nền tảng | Input người dùng (nguồn L1) |
|---|---|
| Express / NestJS | `req.body`, `req.query`, `req.params`, `req.headers`, `req.cookies`; `@Body()`, `@Query()`, `@Param()` |
| Next.js | `request.json()`, `searchParams`, `params`, tham số của Server Action, `formData.get()` |
| Laravel | `$request->input/all/get/query/post()`, `request()`, `Input::` |
| PHP thuần / WordPress | `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_SERVER['HTTP_*']` |
| Django | `request.GET`, `request.POST`, `request.body`, `request.data` (DRF) |
| Flask / FastAPI | `request.args/form/json/values`; tham số của hàm endpoint FastAPI |
| Rails | `params[...]` |
| Spring | `@RequestParam`, `@PathVariable`, `@RequestBody` |
| ASP.NET Core | `[FromQuery]`, `[FromBody]`, `[FromRoute]`, `Request.Query/Form` |
| Go | `c.Query/Param/PostForm` (Gin), `c.QueryParam` (Echo), `r.URL.Query()`, `r.FormValue` |

#### Mức hỗ trợ trong v0.1

- **Nhóm A, làm kỹ** (đủ luật, fixture riêng, cách sửa theo nền tảng): Next.js, React SPA, Express, Laravel, PHP thuần, WordPress, Django, Flask, FastAPI, Supabase/Firebase. Đây là các nền tảng vibecoder Việt Nam hay dùng nhất.
- **Nhóm B, mức cơ bản** (luật cấu hình và các lỗi nặng nhất): Nuxt, SvelteKit, NestJS, Rails, Spring Boot, ASP.NET Core, Go, site tĩnh. Bổ sung dần ở các bản sau.

#### Nhóm A — luật riêng

**Next.js**

| ID | Mức | Bắt gì |
|---|---|---|
| `NEXT-ACTION-NOAUTH` | 🟠 | File `'use server'` có hàm export ghi hoặc xoá dữ liệu mà không gọi hàm kiểm phiên đăng nhập (`auth()`, `getServerSession`, `currentUser`, `getUser`…). Server Action là endpoint công khai, ai cũng gọi được |
| `NEXT-ROUTE-NOAUTH` | 🟠 | `app/api/**/route.ts` hoặc `pages/api/**` export `POST/PUT/PATCH/DELETE` mà không kiểm phiên |
| `NEXT-MIDDLEWARE-ONLY-AUTH` | 🟡 | Chỉ kiểm đăng nhập trong `middleware.ts`, route không tự kiểm lại. Năm 2026 đã có nhiều lỗi vượt middleware (CVE-2026-44575) |
| `NEXT-CLIENT-SECRET-IMPORT` | 🔴 | File `'use client'` import module dùng secret phía server hoặc client DB (`process.env.` không có `NEXT_PUBLIC_`, `prisma`, `service_role`) |
| `NEXT-IMAGE-ANY-HOST` | 🟡 | `images.remotePatterns` có `hostname: '**'` → máy chủ ảnh tải ảnh từ bất kỳ đâu |
| `NEXT-PROD-SOURCEMAP` | ⚪ | `productionBrowserSourceMaps: true` → lộ toàn bộ mã nguồn frontend |

**React SPA (Vite, CRA)**

| ID | Mức | Bắt gì |
|---|---|---|
| `SPA-CLIENT-ONLY-AUTH` | 🟡 | Phân quyền chỉ bằng ẩn hiện giao diện hoặc route guard phía trình duyệt, trong khi gọi thẳng database (Supabase/Firebase) hoặc API không kiểm quyền |
| `SPA-TOKEN-LOCALSTORAGE` | 🟡 | Lưu token đăng nhập dài hạn vào `localStorage`. Chỉ cần một lỗi XSS là bị lấy mất |
| `SPA-BUILD-SOURCEMAP` | ⚪ | `build.sourcemap: true` trong cấu hình Vite cho bản production |
| `SPA-ADMIN-ROUTE-BUNDLED` | ℹ️ | Bundle có route `/admin` kèm endpoint nội bộ. Nhắc kiểm quyền phía server |

**Express / Node API**

| ID | Mức | Bắt gì |
|---|---|---|
| `EXP-STATIC-ROOT` | 🔴 | `express.static('.')`, `express.static(__dirname)` hoặc phục vụ thư mục gốc dự án → tải được `.env`, mã nguồn |
| `EXP-NOSQL-INJECTION` | 🟠 | Mongoose/MongoDB `find/findOne/updateOne` nhận thẳng `req.body`/`req.query` (cho phép `{"$ne": null}`) |
| `EXP-PATH-TRAVERSAL` | 🟠 | `res.sendFile`, `fs.readFile`, `path.join` có `req.params/query` mà không chặn `..` |
| `EXP-SESSION-WEAK` | 🟠 | `express-session`/`cookie-session` có `secret` viết cứng, hoặc cookie `secure: false`/`httpOnly: false` |
| `EXP-NO-RATE-LIMIT-LOGIN` | 🟡 | Route đăng nhập, quên mật khẩu, OTP không có rate limit |
| `EXP-NO-HELMET` | ⚪ | Không dùng `helmet` hoặc tự đặt header bảo mật |

**Laravel**

| ID | Mức | Bắt gì |
|---|---|---|
| `LARA-DEBUG-PROD` | 🔴 | `.env` có `APP_ENV=production` mà `APP_DEBUG=true` → lộ biến môi trường, mật khẩu DB trên trang lỗi |
| `LARA-APP-KEY` | 🔴 | `APP_KEY` rỗng, là giá trị mặc định, hoặc nằm trong file bị commit |
| `LARA-RAW-SQL` | 🔴 | `DB::raw`, `whereRaw`, `selectRaw`, `orderByRaw`, `DB::select` nối chuỗi có `$request` |
| `LARA-MASS-ASSIGN` | 🟠 | Model có `$guarded = []`, hoặc `Model::create($request->all())` / `->update($request->all())` |
| `LARA-BLADE-RAW` | 🟡 | `{!! $biến !!}` với dữ liệu người dùng |
| `LARA-ROUTE-NOAUTH` | 🟠 | Route `admin/*` hoặc route ghi dữ liệu nằm ngoài nhóm `middleware('auth')` |
| `LARA-DEVTOOLS-PROD` | 🟠 | Telescope, Debugbar, Ignition bật ở production, hoặc route `/telescope` không có gate |
| `LARA-ENV-IN-PUBLIC` | 🔴 | Có `.env` trong `public/`, hoặc web root trỏ vào thư mục gốc thay vì `public/` |

**PHP thuần**

| ID | Mức | Bắt gì |
|---|---|---|
| `PHP-SQLI-MYSQLI` | 🔴 | `mysqli_query`/`mysql_query`/`$pdo->query` nối `$_GET/$_POST` thay vì prepared statement |
| `PHP-INCLUDE-INPUT` | 🔴 | `include/require` có biến lấy từ request (LFI/RFI) |
| `PHP-DISPLAY-ERRORS` | 🟡 | `ini_set('display_errors', 1)` hoặc `error_reporting(E_ALL)` để lại trong code chạy thật |
| `PHP-WEAK-PASSWORD` | 🟠 | Băm mật khẩu bằng `md5`/`sha1` thay vì `password_hash` |
| `PHP-UPLOAD-NOCHECK` | 🔴 | `move_uploaded_file` giữ nguyên tên và đuôi file của người dùng, lưu trong thư mục web |
| `PHP-SESSION-FIXATION` | 🟡 | Đăng nhập thành công mà không gọi `session_regenerate_id` |

**Django**

| ID | Mức | Bắt gì |
|---|---|---|
| `DJ-DEBUG-TRUE` | 🔴 | `DEBUG = True` trong file settings dùng cho production (không đọc từ biến môi trường) |
| `DJ-SECRET-KEY` | 🔴 | `SECRET_KEY` viết cứng, nhất là còn tiền tố `django-insecure-` |
| `DJ-ALLOWED-HOSTS-ALL` | 🟡 | `ALLOWED_HOSTS = ['*']` |
| `DJ-RAW-SQL` | 🔴 | `.raw()`, `.extra()`, `cursor.execute()` có f-string, `%` hoặc `+` |
| `DJ-MARK-SAFE` | 🟡 | `mark_safe()`, `|safe`, `{% autoescape off %}` với dữ liệu người dùng |
| `DJ-CSRF-EXEMPT` | 🟠 | `@csrf_exempt` trên view ghi dữ liệu có dùng cookie đăng nhập |
| `DJ-DRF-ALLOWANY` | 🟠 | DRF đặt `AllowAny` làm mặc định, hoặc viewset ghi dữ liệu dùng `AllowAny` |

**Flask**

| ID | Mức | Bắt gì |
|---|---|---|
| `FLASK-DEBUG` | 🔴 | `app.run(debug=True)` hoặc `FLASK_DEBUG=1` ở production → trang debug Werkzeug cho chạy code từ xa |
| `FLASK-SSTI` | 🔴 | `render_template_string` có dữ liệu người dùng (chèn template → chạy code) |
| `FLASK-SECRET-KEY` | 🔴 | `app.secret_key` / `SECRET_KEY` viết cứng hoặc là chuỗi ngắn đoán được |
| `FLASK-SEND-FILE` | 🟠 | `send_file` có đường dẫn từ request thay vì `send_from_directory` |

**FastAPI**

| ID | Mức | Bắt gì |
|---|---|---|
| `FAPI-NOAUTH-WRITE` | 🟠 | Endpoint `@app.post/put/patch/delete` không có `Depends(...)` kiểm đăng nhập, trong khi các endpoint khác có |
| `FAPI-CORS-CREDS-ALL` | 🟠 | `CORSMiddleware(allow_origins=["*"], allow_credentials=True)` |
| `FAPI-DOCS-PROD` | ⚪ | `/docs`, `/redoc`, `/openapi.json` bật ở production, lộ toàn bộ danh sách API |
| `FAPI-RAW-SQL` | 🔴 | `text(f"...")` của SQLAlchemy, `execute` có f-string |

#### Nhóm B — luật cơ bản

| Nền tảng | ID | Mức | Bắt gì |
|---|---|---|---|
| Nuxt | `NUXT-PUBLIC-SECRET` | 🔴 | Secret nằm trong `runtimeConfig.public` |
| Nuxt | `NUXT-SERVER-NOAUTH` | 🟠 | `server/api/*` ghi dữ liệu mà không kiểm phiên |
| SvelteKit | `SVK-PUBLIC-ENV-SECRET` | 🔴 | Secret khai trong `$env/static/public` / `PUBLIC_*` |
| SvelteKit | `SVK-ENDPOINT-NOAUTH` | 🟠 | `+server.ts` hoặc form action ghi dữ liệu mà không kiểm `locals.user` |
| NestJS | `NEST-NO-GUARD` | 🟠 | Controller ghi dữ liệu không có `@UseGuards` và không có guard toàn cục |
| NestJS | `NEST-VALIDATION-WHITELIST` | 🟡 | `ValidationPipe` thiếu `whitelist: true` → nhận thêm field ngoài DTO (mass assignment) |
| Rails | `RAILS-MASTER-KEY` | 🔴 | `config/master.key` hoặc `secret_key_base` bị commit |
| Rails | `RAILS-PERMIT-ALL` | 🟠 | `params.permit!` |
| Rails | `RAILS-RAW-SQL` | 🔴 | `where("... #{params[...]}")`, `find_by_sql` có nội suy |
| Rails | `RAILS-HTML-SAFE` | 🟡 | `.html_safe`, `raw()` với dữ liệu người dùng |
| Spring Boot | `SPRING-ACTUATOR-OPEN` | 🔴 | `management.endpoints.web.exposure.include=*`, nhất là có `env`, `heapdump` |
| Spring Boot | `SPRING-H2-CONSOLE` | 🔴 | `spring.h2.console.enabled=true` ở production |
| Spring Boot | `SPRING-NATIVE-QUERY` | 🔴 | `@Query(nativeQuery = true)` hoặc `createNativeQuery` nối chuỗi |
| Spring Boot | `SPRING-CSRF-OFF` | 🟡 | `csrf().disable()` trên app dùng session cookie |
| ASP.NET Core | `ASPNET-DEV-EXCEPTION` | 🟠 | `UseDeveloperExceptionPage()` không nằm trong khối `IsDevelopment()` |
| ASP.NET Core | `ASPNET-RAW-SQL` | 🔴 | `FromSqlRaw` / `ExecuteSqlRaw` có chuỗi nội suy `$"..."` |
| ASP.NET Core | `ASPNET-CONNSTR-COMMITTED` | 🔴 | `appsettings*.json` có connection string kèm mật khẩu bị commit |
| Go | `GO-SQL-SPRINTF` | 🔴 | `db.Query/Exec(fmt.Sprintf(...))` có dữ liệu request |
| Go | `GO-GIN-DEBUG` | 🟡 | Gin không đặt `gin.SetMode(gin.ReleaseMode)` / `GIN_MODE=release` |
| Go | `GO-TLS-SKIP` | 🟠 | `InsecureSkipVerify: true` |
| Site tĩnh | `STATIC-SECRET-IN-JS` | 🔴 | Key bí mật nằm trong file `.js` được phục vụ công khai |
| Site tĩnh | `STATIC-NO-SEC-HEADERS` | ⚪ | `vercel.json` / `netlify.toml` / `_headers` thiếu CSP, `X-Frame-Options` |


### 4.8 Đăng ký, đăng nhập và phiên

Mục tiêu: tìm phần đăng ký, đăng nhập, quên mật khẩu, OTP và phiên trong code, **chấm theo chuẩn** từng tiêu chí, rồi đưa ra **đề xuất sửa** theo đúng nền tảng. Kết quả là một "phiếu chấm đăng nhập" riêng trong báo cáo (mục 6).

#### Chuẩn dùng để chấm

- **OWASP ASVS 5.0**, chương Authentication và Session Management.
- **OWASP Password Storage Cheat Sheet**: thuật toán băm và tham số tối thiểu.
- **NIST SP 800-63B** (bản 4): chính sách mật khẩu.

Nguyên tắc nền: mật khẩu **không mã hoá mà băm một chiều**. Đường truyền được bảo vệ bằng HTTPS. Mật khẩu chỉ được băm ở server, bằng thuật toán **chậm** và có salt.

| Hạng mục | Chuẩn | Sai thường gặp trong code AI viết |
|---|---|---|
| Đường truyền | HTTPS (TLS 1.2+, nên 1.3), bật HSTS; form gửi qua `POST` | Form `action="http://..."`, gửi mật khẩu qua query string `GET` |
| Lưu mật khẩu | **Argon2id** (tối thiểu 19 MiB bộ nhớ, 2 vòng, 1 luồng) → hoặc **scrypt** (N=2^17, r=8, p=1) → hoặc **bcrypt** (cost ≥ 10, nhớ giới hạn 72 byte) → hoặc **PBKDF2-HMAC-SHA256** ≥ 600.000 vòng | `md5`, `sha1`, `sha256` một lần, `base64`, mã hoá hai chiều (AES) rồi giải mã ra để so, lưu nguyên văn |
| "Mã hoá" ở trình duyệt | Không cần, không thay được HTTPS. Băm ở client thì chuỗi băm trở thành mật khẩu | Băm `md5` bằng JavaScript rồi gửi lên, server lưu thẳng |
| So mật khẩu | Dùng hàm `verify` của thư viện (so sánh thời gian hằng) | `if (hash === input)`, so chuỗi bằng `==` |
| Chính sách mật khẩu | Tối thiểu 8 ký tự (15 nếu chỉ có mật khẩu, không có MFA); cho phép tối đa ≥ 64; không bắt buộc "hoa, thường, số, ký tự đặc biệt"; không bắt đổi định kỳ; chặn mật khẩu đã từng bị lộ; cho dán và dùng trình quản lý mật khẩu | Giới hạn tối đa 16 ký tự, cắt bớt mật khẩu, chặn dán, chỉ kiểm tra ở frontend |
| Thông báo lỗi | Một câu chung: "Email hoặc mật khẩu không đúng" cho cả đăng nhập, đăng ký, quên mật khẩu | "Email không tồn tại" / "Sai mật khẩu" → kẻ tấn công dò được email nào đã có tài khoản |
| Chống dò mật khẩu | Giới hạn số lần theo tài khoản và theo IP, chờ tăng dần, CAPTCHA sau vài lần sai; theo dõi đăng nhập bất thường | Không giới hạn gì; khoá vĩnh viễn tài khoản (bị lợi dụng để khoá người khác) |
| Phiên (cookie) | Tạo lại session ID sau khi đăng nhập; cookie `HttpOnly`, `Secure`, `SameSite=Lax` hoặc `Strict`; có hạn khi không hoạt động và hạn tuyệt đối; đăng xuất thì huỷ phiên ở server | Giữ nguyên session ID cũ (session fixation), cookie thiếu cờ, đăng xuất chỉ xoá cookie ở trình duyệt |
| Phiên (JWT) | `verify` chữ ký, cố định thuật toán, `exp` ngắn (5–15 phút), refresh token xoay vòng và thu hồi được, secret dài ngẫu nhiên | `jwt.decode` không verify, chấp nhận `alg: none`, token sống 30 ngày, secret là `"secret"`, lưu trong `localStorage` |
| Quên mật khẩu | Token ngẫu nhiên ≥ 128 bit từ bộ sinh an toàn, dùng một lần, hết hạn 15–60 phút, lưu dạng băm; link dựng từ domain cấu hình sẵn; đổi xong thì huỷ mọi phiên cũ | Token bằng `Math.random()`/`rand()`/`uniqid()`, không hết hạn, dùng lại được, link dựng từ header `Host` (bị chèn domain giả) |
| OTP / mã xác minh | Sinh bằng bộ sinh ngẫu nhiên an toàn, hết hạn 5–10 phút, giới hạn số lần nhập sai, không trả mã về trong response | `Math.random()`, không giới hạn lần thử (6 chữ số dò được trong vài giờ), trả OTP trong JSON để "test" |
| Đăng ký | Xác minh email, không cho client tự đặt `role`/`is_admin`, giới hạn tốc độ và chống bot | `User.create(req.body)` → tự đăng ký làm admin |
| Đăng nhập bên thứ ba (OAuth) | Có `state` chống CSRF, dùng PKCE, verify `id_token`, chỉ cho `redirect_uri` trong danh sách | Thiếu `state`, nhận `redirect_uri` tuỳ ý, tin email chưa xác minh từ nhà cung cấp |
| MFA | Có TOTP hoặc passkey/WebAuthn, ít nhất cho tài khoản quản trị | Không có MFA cho trang admin |
| Ghi log | Không ghi mật khẩu, token, OTP vào log | `console.log(req.body)` ở route đăng nhập |

#### Cách vibeguard tìm phần đăng nhập trong code

1. **Theo route và tên file:** `login`, `signin`, `register`, `signup`, `forgot`, `reset-password`, `verify`, `otp`, `logout`, `auth`, `session`.
2. **Theo form:** `<input type="password">`, `autocomplete="current-password"/"new-password"`, nơi form đó gửi tới.
3. **Theo thư viện và nhà cung cấp:** `bcrypt`, `argon2`, `passport`, Auth.js/NextAuth, Lucia, Clerk, Supabase Auth, Firebase Auth, Laravel Breeze/Fortify/Sanctum, Django `auth`/allauth, Flask-Login, `fastapi-users`, Devise, Spring Security, ASP.NET Identity.

**Hai trường hợp:**
- **Dùng thư viện hoặc nhà cung cấp có sẵn:** phần băm mật khẩu thường đã đúng. vibeguard chuyển sang kiểm **cấu hình** của nó: secret, thời hạn phiên, callback, xác minh email, rate limit, các route tự viết thêm quanh nó.
- **Tự viết:** chấm đủ mọi tiêu chí trong bảng trên.

#### Luật

| ID | Mức | Bắt gì |
|---|---|---|
| `AUTH-PASS-PLAINTEXT` | 🔴 | Ghi mật khẩu vào DB không qua hàm băm (giá trị từ request đi thẳng vào cột `password`) |
| `AUTH-PASS-FAST-HASH` | 🔴 | Băm mật khẩu bằng `md5`, `sha1`, `sha256`/`sha512` một lần, `crypt()` mặc định, `base64` |
| `AUTH-PASS-REVERSIBLE` | 🔴 | Mã hoá mật khẩu hai chiều (`encrypt`/`decrypt`, `AES`) rồi giải mã ra để so |
| `AUTH-PASS-WEAK-PARAMS` | 🟡 | bcrypt cost < 10, PBKDF2 < 600.000 vòng, Argon2 dưới mức tối thiểu |
| `AUTH-PASS-CLIENT-HASH` | 🟡 | Băm mật khẩu bằng JavaScript ở trình duyệt rồi server lưu thẳng chuỗi đó |
| `AUTH-PASS-COMPARE` | 🟠 | So chuỗi băm hoặc token bằng `==`/`===`/`strcmp` thay vì hàm `verify` hoặc so sánh thời gian hằng |
| `AUTH-PASS-POLICY` | 🟡 | Tối thiểu dưới 8 ký tự; tối đa dưới 64; bị cắt bớt; chỉ kiểm ở frontend |
| `AUTH-PASS-IN-GET` | 🟠 | Form đăng nhập dùng `method="get"`, hoặc mật khẩu đi qua query string |
| `AUTH-FORM-HTTP` | 🟠 | `action="http://…"`, hoặc trang đăng nhập không ép HTTPS |
| `AUTH-USER-ENUM` | 🟡 | Thông báo hoặc mã HTTP khác nhau giữa "không có tài khoản" và "sai mật khẩu" (đăng nhập, đăng ký, quên mật khẩu) |
| `AUTH-NO-RATE-LIMIT` | 🟠 | Route đăng nhập, quên mật khẩu, OTP không có rate limit hoặc khoá tạm |
| `AUTH-SESSION-FIXATION` | 🟠 | Đăng nhập thành công mà không tạo lại session (`session_regenerate_id`, `req.session.regenerate`, `$request->session()->regenerate()`, `cycle_key`) |
| `AUTH-COOKIE-FLAGS` | 🟠 | Cookie phiên thiếu `HttpOnly`, `Secure` hoặc `SameSite` |
| `AUTH-LOGOUT-CLIENT-ONLY` | 🟡 | Đăng xuất chỉ xoá cookie hay token ở trình duyệt, phiên hoặc refresh token vẫn còn hiệu lực ở server |
| `AUTH-JWT-LONG-LIVED` | 🟡 | Access token sống hơn 1 ngày, hoặc không có `exp` |
| `AUTH-JWT-WEAK-SECRET` | 🔴 | Secret JWT viết cứng, ngắn hơn 32 byte, hoặc là giá trị mẫu (`secret`, `changeme`, `your-secret-key`) |
| `AUTH-TOKEN-INSECURE-RANDOM` | 🔴 | Token reset, OTP, session ID sinh bằng `Math.random()`, `rand()`, `mt_rand()`, `uniqid()`, `random.random()`, `Date.now()` |
| `AUTH-RESET-NO-EXPIRY` | 🟠 | Token quên mật khẩu không có hạn, hoặc không bị xoá sau khi dùng |
| `AUTH-RESET-HOST-HEADER` | 🟠 | Link đặt lại mật khẩu dựng từ `req.headers.host`, `$_SERVER['HTTP_HOST']`, `request.get_host()` |
| `AUTH-RESET-NO-REVOKE` | 🟡 | Đổi mật khẩu xong không huỷ các phiên và refresh token cũ |
| `AUTH-OTP-NO-LIMIT` | 🟠 | Kiểm OTP mà không đếm số lần sai |
| `AUTH-OTP-IN-RESPONSE` | 🔴 | Trả OTP hoặc token reset trong response của API |
| `AUTH-REGISTER-ROLE` | 🔴 | Đăng ký nhận `role`, `is_admin`, `permissions` từ request (mass assignment) |
| `AUTH-NO-EMAIL-VERIFY` | ⚪ | Tài khoản dùng được ngay mà không xác minh email (cảnh báo khi app có thanh toán hoặc dữ liệu nhạy cảm) |
| `AUTH-OAUTH-NO-STATE` | 🟠 | Luồng OAuth tự viết không có `state`/PKCE, hoặc `redirect_uri` lấy từ request |
| `AUTH-LOG-SECRETS` | 🟠 | Ghi `req.body`, `password`, `token`, `otp` vào log ở route xác thực |
| `AUTH-ADMIN-NO-MFA` | ℹ️ | Có trang quản trị mà không thấy MFA. Đây là đề xuất, không trừ điểm |

#### Đề xuất sửa

Mỗi lỗi đi kèm **đoạn code sửa theo đúng nền tảng**. Ví dụ với `AUTH-PASS-FAST-HASH`:

| Nền tảng | Đề xuất |
|---|---|
| Node.js | `argon2.hash(pw, { type: argon2.argon2id })` / `argon2.verify(hash, pw)`, hoặc `bcrypt.hash(pw, 12)` |
| PHP thuần / WordPress | `password_hash($pw, PASSWORD_ARGON2ID)` / `password_verify()`. WordPress đã tự băm, đừng tự lưu mật khẩu vào bảng riêng |
| Laravel | `Hash::make()` / `Hash::check()`, đặt `HASH_DRIVER=argon2id` |
| Django | Đặt `Argon2PasswordHasher` lên đầu `PASSWORD_HASHERS`, dùng `make_password`/`check_password` |
| Python (Flask/FastAPI) | `argon2-cffi`: `PasswordHasher().hash()` / `.verify()` |
| Go | `golang.org/x/crypto/argon2` hoặc `bcrypt.GenerateFromPassword(pw, 12)` |

Báo cáo xếp đề xuất theo 3 mức:
1. **Sửa ngay:** các lỗi 🔴.
2. **Nên sửa trong tuần:** các lỗi 🟠.
3. **Nâng cấp:** chuyển sang passkey/MFA, chặn mật khẩu đã từng bị lộ (danh sách nhúng offline, hoặc API k-anonymity của Have I Been Pwned khi người dùng cho phép).

Với hệ thống đang lưu mật khẩu bằng `md5`, báo cáo kèm **hướng chuyển đổi không bắt người dùng đặt lại mật khẩu**: lần đăng nhập đúng tiếp theo thì băm lại bằng Argon2id, hoặc bọc tạm `argon2(md5_cũ)` cho toàn bộ bảng ngay lập tức.


### 4.9 Thử trực tiếp form đăng nhập trên site của chính mình

Đọc code (mục 4.8) không trả lời được hết: rate limit có thật sự chạy sau proxy không, cookie thực tế có đủ cờ không, đăng xuất có huỷ phiên ở server không. Lệnh `vibeguard probe-auth` gửi một số ít request có kiểm soát tới site **của chính người dùng** để xác nhận, rồi gộp kết quả vào phiếu chấm đăng nhập.

```bash
export VIBEGUARD_TEST_USER='test+vg@mysite.com'
export VIBEGUARD_TEST_PASS='...'          # tài khoản thử do người dùng tự tạo
vibeguard probe-auth https://mysite.com --login /login [--forgot /forgot-password]
                     [--api POST:/api/auth/login --fields email,password]
                     [--from-scan report.json] [--allow-register] [--max-requests 60]
```

#### Hàng rào an toàn (bắt buộc, không tắt được)

- **Chứng minh là chủ site trước khi chạy:** người dùng đặt file `/.well-known/vibeguard-<mã>.txt` (vibeguard sinh mã) hoặc bản ghi DNS `TXT`. Không xác minh được thì không gửi request đăng nhập nào, chỉ chạy các kiểm tra thụ động (header, HTML của trang).
- **Chỉ dùng tài khoản thử của người dùng** (đọc từ biến môi trường, không bao giờ nhận qua tham số dòng lệnh hay chat, không ghi vào log hay báo cáo) và email không tồn tại trên domain `.invalid`. **Không đoán mật khẩu** của bất kỳ tài khoản thật nào. Mật khẩu sai dùng để thử luôn là chuỗi ngẫu nhiên.
- **Ngân sách cố định:** mặc định tối đa 60 request mỗi lần chạy (trần cứng 100), tối đa 1 request mỗi giây. Dừng ngay khi gặp `429`, CAPTCHA hoặc thông báo khoá (ghi nhận là "Đạt").
- **Không đụng nhà cung cấp bên ngoài:** bỏ qua mọi form trỏ sang Google, Facebook, Auth0, Clerk, Supabase Auth, Firebase Auth. Với các dịch vụ này chỉ kiểm cấu hình phía site.
- **Không vượt CAPTCHA, không thử khai thác** (SQL injection, XSS) trên form. Những lỗi đó chỉ kiểm bằng cách đọc code.
- **Không tạo tài khoản rác:** thử đăng ký chỉ chạy khi có `--allow-register`, dùng email `+vg` của người dùng, và nhắc người dùng xoá sau đó.

#### Tìm form và endpoint

1. **Có báo cáo quét code** (`--from-scan`): lấy đúng route đăng nhập, quên mật khẩu, OTP, tên trường đã tìm thấy ở mục 4.8.
2. **Trang render phía server:** đọc HTML để tìm `<form>` có `input[type=password]`, trường CSRF, `action`, `method`.
3. **SPA (React, Vue) không có form trong HTML:** người dùng khai `--api POST:/api/auth/login --fields email,password`.

#### Các phép thử

| ID | Mức nếu không đạt | Cách thử | Số request |
|---|---|---|---|
| `LIVE-HTTPS` | 🟠 | Mở `http://` trang đăng nhập: có chuyển sang `https://` không, có HSTS không, `action` của form có là https không | 2 |
| `LIVE-PASS-IN-URL` | 🟠 | Form dùng `GET`, hoặc API nhận mật khẩu qua query string | 0 (đọc HTML) |
| `LIVE-CSRF` | 🟡 | Form đăng nhập có token CSRF không; nếu không thì cookie có `SameSite` không | 0–1 |
| `LIVE-COOKIE-FLAGS` | 🟠 | Đăng nhập bằng tài khoản thử, đọc `Set-Cookie` của phiên: `HttpOnly`, `Secure`, `SameSite`, thời hạn | 1 |
| `LIVE-SESSION-FIXATION` | 🟠 | So cookie phiên trước và sau khi đăng nhập: phải khác nhau | 2 |
| `LIVE-LOGOUT-REVOKE` | 🟠 | Đăng xuất, rồi dùng lại cookie hoặc token cũ gọi một trang cần đăng nhập: phải bị từ chối | 3 |
| `LIVE-USER-ENUM` | 🟡 | So response khi đăng nhập sai với email tài khoản thử và với email không tồn tại: mã HTTP, nội dung, độ dài; thời gian phản hồi chênh lệch đều đặn qua 5 lần mỗi bên. Làm tương tự với form quên mật khẩu | 10–20 |
| `LIVE-RATE-LIMIT` | 🟠 | Gửi mật khẩu sai cho **tài khoản thử**, 1 lần mỗi giây, tối đa 20 lần: có `429`, CAPTCHA, chờ tăng dần hoặc khoá tạm không. Sau đó đăng nhập đúng để xác nhận tài khoản không bị khoá vĩnh viễn | ≤ 21 |
| `LIVE-VERBOSE-ERROR` | 🟡 | Gửi trường thiếu hoặc sai kiểu (bỏ trống email, gửi mảng): response có lộ stack trace, câu SQL, đường dẫn file không | 2 |
| `LIVE-TOKEN-IN-RESPONSE` | 🔴 | Gửi yêu cầu quên mật khẩu hoặc OTP cho tài khoản thử: response có chứa token, mã OTP, link reset không | 1–2 |
| `LIVE-RESET-HOST` | 🟠 | Gửi yêu cầu quên mật khẩu kèm header `Host`/`X-Forwarded-Host` giả. Server nhận bình thường thì cảnh báo, và nhắc người dùng mở email của tài khoản thử xem link trỏ về domain nào | 1 |
| `LIVE-JWT` | 🟡 | Nếu đăng nhập trả về JWT: đọc phần header và payload (không cần khoá) để kiểm `alg`, có `exp` không, thời hạn bao lâu | 0 (dùng lại request đăng nhập) |
| `LIVE-PASS-POLICY` | 🟡 | Chỉ khi có `--allow-register`: thử đăng ký với mật khẩu 6 ký tự; được chấp nhận thì không đạt | 1–2 |

Tổng cho một lần chạy đầy đủ khoảng 45–60 request, trong khoảng 1–2 phút.

#### Kết quả

- Mỗi phép thử ghi ✅ Đạt / ❌ Không đạt / ❔ Không thử được (thiếu tài khoản thử, chưa xác minh chủ site, bị CAPTCHA chặn trước…), kèm request và response rút gọn làm bằng chứng. Mật khẩu, cookie và token đều được che.
- Kết quả gộp vào **phiếu chấm đăng nhập** (mục 6). Nếu đọc code và thử trực tiếp cho kết quả khác nhau thì ghi cả hai. Ví dụ: "code có rate limit nhưng thử trực tiếp không bị chặn → có thể proxy hoặc CDN làm mọi request mang cùng IP, hoặc middleware chưa được gắn vào route".
- Đề xuất xếp 3 mức như mục 4.8, kèm cách sửa theo nền tảng đã nhận diện (mục 4.7).


### 4.10 Quét website từ bên ngoài (không cần mã nguồn)

`vibeguard web <url>` khám một website chỉ từ những gì trình duyệt nhìn thấy. Có **hai mức**, và mức được chạy phụ thuộc vào việc site đã được xác minh là của người dùng hay chưa.

| | Mức 1: Thụ động | Mức 2: Chủ động |
|---|---|---|
| Dùng cho | **Website bất kỳ** | Chỉ site đã xác minh bằng `vibeguard verify` (file `/.well-known/vibeguard-<mã>.txt` hoặc DNS `TXT`) |
| Gửi gì | Chỉ những request một người truy cập bình thường cũng gửi: trang chủ, các trang công khai liên kết từ đó, file JS/CSS cùng domain | Thêm request tới đường dẫn không công khai và các phép thử có kiểm soát |
| Ngân sách | Tối đa 50 trang và 100 tài nguyên, 2 request/giây, tôn trọng `robots.txt` | Thêm tối đa 100 request, 1 request/giây |
| Kết luận trong báo cáo | "Khám từ bên ngoài", không chấm điểm toàn diện | Như mức 1, cộng phần kiểm chủ động |

Mọi request gửi kèm `User-Agent: vibeguard/<phiên bản> (+<link giải thích>)` để chủ site nhận ra và lọc log.

#### Mức 1: Thụ động, cho website bất kỳ

| ID | Mức | Bắt gì |
|---|---|---|
| `WEB-NO-HTTPS` | 🟠 | Không có HTTPS, hoặc HTTP không chuyển sang HTTPS |
| `WEB-TLS-WEAK` | 🟠 | Chứng chỉ hết hạn, sắp hết hạn (≤ 14 ngày), sai tên miền; còn nhận TLS 1.0/1.1 |
| `WEB-NO-HSTS` | 🟡 | Thiếu header `Strict-Transport-Security` |
| `WEB-HEADERS` | ⚪ | Thiếu CSP, `X-Frame-Options`/`frame-ancestors`, `X-Content-Type-Options`, `Referrer-Policy` |
| `WEB-COOKIE-FLAGS` | 🟡 | Cookie trông như cookie phiên mà thiếu `HttpOnly`, `Secure`, `SameSite` |
| `WEB-MIXED-CONTENT` | 🟡 | Trang HTTPS tải script hoặc form qua HTTP |
| `WEB-JS-SECRET` | 🔴 | Bundle JS chứa secret: `service_role` Supabase, `sk_live_` Stripe, key OpenAI/Anthropic, AWS secret, private key, token GitHub. Không báo key được phép công khai (anon key Supabase, cấu hình web Firebase, `pk_live_` Stripe) |
| `WEB-SOURCEMAP-PUBLIC` | 🟡 | `//# sourceMappingURL=` trỏ tới file `.map` tải được: lộ toàn bộ mã nguồn frontend. Chỉ kiểm file `.map` mà chính bundle JS tham chiếu |
| `WEB-STACK-VULNERABLE` | theo CVSS | Nhận nền tảng và phiên bản (mục 4.7) từ thẻ `generator`, `?ver=`, đường dẫn `/wp-content/plugins/<tên>/`, `/_next/`, header `X-Powered-By`/`Server`, tên cookie; rồi tra OSV, kho lỗ hổng WordPress và `DEP-MUST-PATCH`. Ghi rõ độ chắc chắn của phiên bản đoán được |
| `WEB-JS-LIB-OLD` | 🟡 | Thư viện frontend có lỗ hổng đã biết theo phiên bản (jQuery, Bootstrap, Lodash, Angular cũ…) |
| `WEB-VERSION-DISCLOSURE` | ⚪ | Header hoặc HTML lộ phiên bản chính xác (`X-Powered-By: PHP/7.4.3`, `generator` WordPress) |
| `WEB-LOGIN-FORM` | 🟠 | Form có `input[type=password]` gửi qua HTTP hoặc `method="get"`, thiếu token CSRF, chặn dán mật khẩu. Chỉ đọc HTML, **không gửi form** |
| `WEB-ERROR-LEAK` | 🟡 | Trang công khai đang hiển thị stack trace, thông báo lỗi SQL, trang debug (Laravel Ignition, Django debug, Werkzeug) |
| `WEB-API-HINT` | ℹ️ | Endpoint API, URL Supabase/Firebase, đường dẫn admin tìm thấy trong JS. Chỉ liệt kê để chủ site tự kiểm, **không gọi thử** |
| `WEB-SECURITY-TXT` | ℹ️ | Có hay không `/.well-known/security.txt` (dùng để biết cách báo lỗi cho chủ site) |

Khi thấy dấu hiệu cần kiểm sâu hơn (ví dụ JS có URL Supabase, site là WordPress), báo cáo ghi "cần chủ site xác minh để kiểm tiếp ở mức 2", không tự làm.

#### Mức 2: Chủ động, chỉ cho site đã xác minh

| ID | Mức | Cách thử |
|---|---|---|
| `WEBV-SENSITIVE-FILE` | 🔴 | `GET` một danh sách cố định: `/.env`, `/.git/HEAD`, `/.git/config`, `/wp-config.php.bak`, `/backup.zip`, `/db.sql`, `/.DS_Store`, `/phpinfo.php`, `/server-status`… (khoảng 40 đường dẫn). Chỉ kiểm mã trạng thái và vài byte đầu, không tải hết nội dung |
| `WEBV-DIR-LISTING` | 🟡 | Liệt kê thư mục ở `/uploads/`, `/wp-content/uploads/`, `/static/`, `/backup/` |
| `WEBV-WP-USERS` | 🟡 | `/wp-json/wp/v2/users`, `/?author=1` lộ tên đăng nhập |
| `WEBV-WP-XMLRPC` | 🟡 | `xmlrpc.php` bật và nhận `system.multicall` (gửi 1 request `system.listMethods`, không thử đăng nhập) |
| `WEBV-SUPABASE-RLS` | 🔴 | Dùng anon key và URL tìm được trong JS, gọi `GET /rest/v1/<bảng>?limit=1` với các bảng thấy trong bundle. **Chỉ đọc 1 dòng, chỉ ghi nhận "đọc được / bị chặn"**, không lưu dữ liệu vào báo cáo, không thử ghi |
| `WEBV-FIREBASE-OPEN` | 🔴 | Đọc thử `/.json?shallow=true` của Realtime Database, hoặc một collection Firestore thấy trong JS, với cấu hình công khai |
| `WEBV-CORS` | 🟠 | Gửi `Origin: https://evil.example`: API có phản hồi lại đúng origin đó kèm `Access-Control-Allow-Credentials: true` không |
| `WEBV-DB-PORT` | 🔴 | Như `--external-db-check` (mục 4.6): mở rồi đóng kết nối TCP tới cổng database phổ biến trên IP của domain |
| `WEBV-AUTH` | — | Gọi `probe-auth` (mục 4.9) nếu tìm thấy form đăng nhập và người dùng đã đặt tài khoản thử |

#### Không làm, ở cả hai mức

- Không gửi payload tấn công (SQL injection, XSS, path traversal, SSRF), không dò thư mục bằng wordlist lớn, không dò cổng ngoài danh sách database, không vượt CAPTCHA hay WAF.
- **Không dùng secret tìm thấy.** Thấy key bị lộ trên site người khác thì chỉ báo, kèm 4 ký tự đầu và cuối, cùng hướng dẫn báo cho chủ site (`security.txt`, email `security@`). Không gọi thử API bằng key đó.
- Không lưu nội dung trang hay dữ liệu cá nhân trong báo cáo, chỉ lưu bằng chứng rút gọn (URL, header, vài byte đã che).
- Mức 2 không chạy nếu xác minh thất bại, và xác minh chỉ có hiệu lực 24 giờ cho đúng domain đó (subdomain phải xác minh riêng).

#### Báo cáo

- Tiêu đề ghi rõ **"Khám từ bên ngoài, mức 1"** hoặc **"mức 2"**, kèm danh sách những gì **không kiểm được khi không có mã nguồn**: cách băm mật khẩu, IDOR và phân quyền, SQL injection bên trong, cấu hình server và database.
- Gợi ý bước tiếp: xác minh để chạy mức 2, rồi `vibeguard scan` mã nguồn và `vibeguard server` để khám đầy đủ.
- `--out report.md` để gửi cho chủ site. Báo cáo mức 1 không chứa gì mà người ngoài không tự thấy được.

---

## 5. Hook Claude Code

Claude Code gọi `vibeguard hook` trước mỗi tool, gửi JSON qua stdin. Nếu chặn, vibeguard thoát với mã `2` và ghi lý do bằng tiếng Việt vào stderr. Claude đọc lý do đó rồi tự sửa. Nếu không chặn thì thoát `0`. Mỗi lần kiểm phải xong dưới 100 ms, và lỗi nội bộ không được làm treo phiên (fail-open kèm cảnh báo).

### Khi AI ghi file (`Write`, `Edit`, `MultiEdit`)
Chạy `scan_text` trên nội dung mới, áp dụng luật theo đuôi file.

| Chặn | Ví dụ |
|---|---|
| Secret thật | Dán `sk-ant-…` vào `src/App.tsx` |
| `service_role` ở client | `createClient(url, SERVICE_ROLE_KEY)` trong component React |
| Băm mật khẩu yếu, token không an toàn | `md5($password)`, `crypto.createHash('sha256')` cho mật khẩu, `Math.random()` để sinh OTP hay token reset |
| Code dạng backdoor | `eval(base64_decode(` hoặc tạo file `.php` trong `uploads/` |
| Luật 🔴 khác | `WP-SQLI-NO-PREPARE`, `WP-REST-OPEN`, `FIREBASE-RULES-OPEN`, `SUPA-RLS-DISABLED`, `LARA-RAW-SQL`, `FLASK-SSTI`, `EXP-STATIC-ROOT`, `NEXT-CLIENT-SECRET-IMPORT`… Hook nhận diện nền tảng theo thư mục chứa file đang ghi, rồi áp đúng luật của nền tảng đó |
| Ghi qua symlink ra ngoài dự án | Đường dẫn sau khi đi theo symlink nằm ngoài thư mục gốc |

Luật 🟠/🟡 **không chặn**. Hook chỉ in cảnh báo vào stdout để AI biết.

### Khi AI chạy lệnh (`Bash`)

| Chặn | Ví dụ |
|---|---|
| Commit file nhạy cảm | `git add .env`, `git add wp-config.php`, `git add -A` khi `.env` chưa có trong `.gitignore` |
| Xoá nguy hiểm | `rm -rf /`, `rm -rf ~`, `rm -rf *` ở thư mục gốc dự án |
| Tải về rồi chạy | `curl … \| sh`, `wget … \| bash` |
| Gửi secret ra ngoài | `cat .env \| curl`, lệnh `curl`/`wget` có `-d @.env` |
| Push đè | `git push --force` lên `main`/`master` |
| Quyền quá rộng | `chmod -R 777` |
| Cài gói đáng ngờ | `npm/pnpm/yarn/bun add`, `pip install`, `composer require` với gói **không tồn tại**, **đăng chưa đầy 7 ngày**, **dưới 100 lượt tải/tuần**, hoặc **tên gần giống gói nổi tiếng** (khoảng cách sửa ≤ 2) |

Riêng gói có script `postinstall` thì không chặn, chỉ cảnh báo kèm gợi ý dùng `--ignore-scripts`. Khi đang offline, bước kiểm gói chỉ cảnh báo.

### Cấu hình
File `.vibeguard.toml` ở gốc dự án dùng để:
- tắt luật (`disable = ["WP-FILE-EDIT-ON"]`);
- bỏ qua đường dẫn;
- đổi ngưỡng chặn;
- khai báo danh sách gói tin dùng.

Mỗi lần bỏ qua phải có lý do:

```toml
[[ignore]]
rule = "SECRET-HIGH-ENTROPY"
path = "tests/fixtures/**"
reason = "dữ liệu giả cho test"
```

---

## 6. Báo cáo và điểm an toàn

### Định dạng
- **Terminal:** có màu, nhóm theo mức độ, mỗi lỗi 3–4 dòng.
- **`--out report.md`:** bản Markdown để gửi cho người sửa.
- **`--json`:** schema cố định bằng tiếng Anh cho CI đọc.

### Bố cục báo cáo
1. **Kết luận**: ĐẠT / CẦN SỬA / KHÔNG ĐẠT, kèm điểm an toàn.
2. **Khám tổng quát**: các nền tảng nhận diện được kèm phiên bản và căn cứ nhận diện (ví dụ "Laravel 10.48 — từ `composer.lock`"), phiên bản WordPress, số file đã quét, số file lõi khớp checksum. Với server: hệ điều hành, các cổng đang mở ra internet, các site tìm thấy, mục nào chưa kiểm vì thiếu quyền.
3. **Việc cần làm ngay**: tối đa 5 việc ưu tiên cao nhất, viết dạng hành động. Ví dụ: "Thu hồi key OpenAI cũ, rồi chuyển sang biến môi trường phía server".
4. **Chi tiết từng lỗi**: mức độ, `file:dòng`, đoạn code đã che secret, vì sao nguy hiểm, cách sửa.
5. **Phiếu chấm đăng nhập** (khi tìm thấy luồng xác thực): mỗi hạng mục trong bảng chuẩn ở mục 4.8 một dòng, kết quả ✅ Đạt / ❌ Không đạt / ❔ Không xác định được từ code, kèm đề xuất xếp 3 mức: sửa ngay, nên sửa trong tuần, nâng cấp.
6. **Độ phủ**: luật đã chạy, luật bị tắt, file bị bỏ qua và lý do.

### Ví dụ một lỗi

```
🔴 WP-REST-OPEN  wp-content/plugins/my-booking/api.php:42
   register_rest_route('booking/v1', '/cancel', ['methods' => 'POST',
     'permission_callback' => '__return_true', ...])
   Vì sao: ai cũng gọi được API huỷ đặt chỗ mà không cần đăng nhập.
   Cách sửa: 'permission_callback' => fn() => current_user_can('edit_posts')
```

### Điểm an toàn (0–100)
```
điểm = max(0, 100 − 25·Critical − 10·High − 3·Medium − 1·Low)
```
- Mỗi luật chỉ trừ điểm tối đa 3 lần, để một lỗi lặp nhiều nơi không đè hết điểm.
- Kết luận: có Critical → **KHÔNG ĐẠT**; có High → **CẦN SỬA**; còn lại → **ĐẠT**.
- Khi quét nhiều server (`--hosts`), báo cáo có thêm bảng tổng: mỗi server một dòng gồm điểm, số lỗi theo mức độ và lỗi nặng nhất.

---

## 7. Kiểm thử

- **Fixtures** trong `tests/fixtures/`: mỗi dự án mẫu kèm file `expected.json` ghi các lỗi phải bắt.
  - `nextjs-supabase/`, `vite-firebase/`, `express-api/`, `python-fastapi/`
  - Mỗi nền tảng nhóm A (mục 4.7) có ít nhất một fixture riêng: `laravel-app/`, `php-thuan/`, `django-app/`, `flask-app/`, `react-vite-spa/`; nhóm B mỗi nền tảng một fixture nhỏ
  - `auth-*/`: mỗi nền tảng nhóm A có một bản đăng nhập tự viết cài sẵn lỗi (md5, thông báo lỗi lộ email, OTP `Math.random`, reset dựng từ header `Host`, không tạo lại session) và một bản viết đúng chuẩn để kiểm không báo nhầm
  - `probe-auth`: chạy trong Docker các app đăng nhập mẫu (Express, Laravel, Django, Next.js), mỗi app có bản sai (không rate limit, không tạo lại session, lộ email, trả OTP trong response) và bản đúng. Kiểm số request không vượt ngân sách, và không chạy được khi chưa xác minh chủ site
  - `vibeguard web`: các site mẫu chạy trong Docker (WordPress có plugin cũ, Next.js lộ `service_role` trong bundle và có source map, Laravel bật debug, Supabase local chưa bật RLS); kiểm mức 1 không gửi request nào ngoài danh sách cho phép, không vượt ngân sách, và mức 2 bị từ chối khi chưa xác minh
  - `monorepo/`: Next.js + Laravel + Django trong cùng repo, kiểm tra nhận diện đúng từng thư mục con và không áp nhầm luật
  - `wp-plugin-vibecoded/`: plugin do AI viết, cài sẵn 10 lỗi
  - `wp-site-infected/`: site có file lõi bị sửa, webshell trong `uploads/`, dump `.sql` có script lạ
- **Bẫy an toàn**: code trông giống lỗi nhưng an toàn, ví dụ `$wpdb->prepare` đúng cách, anon key Supabase, `.env.example`, `jwt.verify`. Mục tiêu là **không báo nhầm**.
- **Chỉ tiêu v0.1**: bắt ≥ 95% lỗi cài sẵn, báo nhầm ≤ 1 trên mỗi fixture.
- **Hiệu năng**: benchmark trên bản WordPress mới nhất cùng 20 plugin phổ biến.
- **Hook**: test đầu vào JSON giả cho từng tool, đo thời gian mỗi lần kiểm dưới 100 ms.
- **Server**:
  - Luật server test bằng output mẫu của `server_facts.sh` (file văn bản), không cần server thật.
  - `server_facts.sh` kiểm bằng `shellcheck` và bằng bước kiểm danh sách lệnh cho phép; chạy thử trong container Ubuntu, Debian, Rocky, Alpine (có và không có `bash` 4+, thiếu `ss`, thiếu `docker`) để chắc nó không lỗi khi thiếu lệnh.
  - Test tích hợp chạy trong container Docker Ubuntu 22.04/24.04, Debian 12, Rocky 9, cài sẵn lỗi: Redis không mật khẩu, nginx `autoindex`, `.git` trong thư mục web, cron độc giả lập, SSH cho đăng nhập root.
  - Test SSH vào container có `sshd`, cả khi có và không có `sudo`, và khi `/tmp` là `noexec`.
  - Database: docker-compose dựng MySQL 8, MariaDB 10.11, PostgreSQL 16, MongoDB 7, Redis 7 với cả cấu hình sai (`root@'%'`, `pg_hba trust`, Mongo không bật auth, Redis `protected-mode no`) lẫn cấu hình đúng, để kiểm vừa bắt đủ lỗi vừa không báo nhầm. Kiểm `--db-inspect` chạy được ở chế độ chỉ đọc và không để lại thay đổi nào trong database.

---

## 8. Rủi ro, lộ trình và câu hỏi mở

### Rủi ro

| Rủi ro | Cách giảm |
|---|---|
| Dò mẫu chuỗi báo nhầm nhiều, người dùng tắt luôn công cụ | Tách confidence; hook chỉ chặn luật 🔴 có confidence High; có bẫy an toàn trong test |
| Hook làm chậm hoặc làm hỏng phiên AI | Giới hạn thời gian; lỗi nội bộ thì fail-open; cache kết quả kiểm gói 24 giờ |
| Điều khoản API kho lỗ hổng WordPress | Chọn nguồn sau khi đọc điều khoản; cho phép tắt; người dùng tự nhập API token nếu nguồn yêu cầu |
| Zip độc (zip-slip, bom giải nén) | Chuẩn hoá đường dẫn, giới hạn tổng dung lượng và số file khi giải nén |
| Khám server làm treo hoặc nặng server đang chạy thật | Giới hạn CPU bằng `nice`/`ionice`; bỏ qua file lớn; tổng thời gian tối đa 5 phút; không quét `/proc` hay `/sys` sâu |
| `probe-auth` bị dùng để tấn công site người khác, hoặc làm khoá tài khoản | Bắt buộc xác minh chủ site bằng file `.well-known` hoặc DNS; chỉ thử trên tài khoản thử của người dùng; trần cứng 100 request, 1 request/giây; dừng khi gặp `429`/CAPTCHA; cuối cùng đăng nhập đúng để chắc tài khoản thử không bị khoá |
| `probe-auth` làm nhiễu log hoặc kích hoạt cảnh báo của WAF | Gửi `User-Agent: vibeguard-probe/<phiên bản>` để chủ site lọc log; báo trước số request sẽ gửi và hỏi xác nhận trước khi chạy (bỏ qua bằng `--yes`) |
| `vibeguard web` bị dùng để do thám site người khác | Mức 1 chỉ tải những gì người truy cập bình thường thấy, tôn trọng `robots.txt`, ngân sách nhỏ; mọi thứ chủ động chỉ sau xác minh; không bao giờ dùng secret tìm thấy; `User-Agent` nhận diện được |
| Đoán sai phiên bản từ bên ngoài → báo lỗ hổng không có thật | Ghi độ chắc chắn và căn cứ cho từng phiên bản đoán được; phiên bản không chắc thì báo "có thể ảnh hưởng" ở mức Info |
| `--db-inspect` đụng vào database đang chạy thật | Chỉ bật khi người dùng yêu cầu; phiên chỉ đọc; giới hạn thời gian mỗi truy vấn; chỉ đọc bảng hệ thống (user, quyền), không đọc dữ liệu của app |
| Người dùng chạy vào server không phải của mình | Ghi rõ điều khoản trong README; không có tính năng dò cổng hay thử khai thác; kiểm từ bên ngoài chỉ với domain do người dùng khai báo |
| Script chạy trên server thật gây hại hoặc lộ dữ liệu | Danh sách lệnh cho phép cố định và được CI kiểm; không ghi file lên server; che mật khẩu ngay trong script trước khi gửi về; người dùng xem được script bằng `vibeguard server --print-script` trước khi chạy |
| Bash khác nhau giữa các bản phân phối | Chỉ dùng tính năng bash 4+ phổ biến; lệnh thiếu thì bỏ qua và ghi lại; test trên nhiều container |
| Railgun và các hook khác làm cùng mảng | Tập trung vào điểm khác biệt: Supabase, WordPress, mã nguồn tải về, tiếng Việt |

### Lộ trình

| Bản | Nội dung chính |
|---|---|
| **v0.1** | Những gì mô tả trong tài liệu này, gồm cả động cơ, skill và plugin (mục 9), phát hành **một lần, trọn gói**, không chia bản nhỏ. Thứ tự làm bên trong: lõi quét và báo cáo → secret, Supabase/Firebase, code chung → nhận diện nền tảng (4.7) → WordPress → đăng nhập (4.8) → khám server và database → `probe-auth` → `vibeguard web` → hook và MCP → skill và plugin → kiểm thử tổng |
| **v0.2** | `agent-audit`: tìm Unicode ẩn trong `CLAUDE.md`/`.cursorrules`/`AGENTS.md`, hook lạ trong `.claude/settings.json`, `.mcp.json`, lưu hash mô tả tool MCP để báo khi bị đổi. Thêm `--pr`/`--range` |
| **v0.3** | Thêm `vibeguard fix` cho các sửa đơn giản (chuyển key sang `.env`, thêm `.gitignore`), khám server định kỳ và báo qua Telegram |
| **v0.4** | Hook cho Cursor và Codex, git pre-commit, GitHub Action |
| **v1.0** | Cầu nối sang vbsec cho rà soát sâu, chế độ managed cho team |

### Câu hỏi mở
1. Dùng nguồn lỗ hổng WordPress nào: WPScan, Wordfence Intelligence hay Patchstack?
2. Giấy phép mã nguồn: MIT (như vbsec) hay AGPL để giữ bản thương mại?
3. Phát hành qua đâu: `cargo install`, Homebrew, file tải về trên GitHub Releases, hay cả ba?
4. Ngưỡng chặn mặc định của hook: chỉ 🔴, hay cả 🟠?
5. Có cần bản tiếng Anh ngay từ v0.1 để đưa lên cộng đồng quốc tế không?
6. Danh sách nền tảng nhóm A (làm kỹ) ở mục 4.7 có đúng với khách hàng mục tiêu không? Ví dụ có cần thêm Haravan/Shopify theme, Strapi, Directus, PocketBase?
7. ~~Quét server: chép binary hay chạy lệnh đọc qua SSH?~~ **Đã chốt:** Rust trên máy người dùng + script bash `server_facts.sh` chạy qua SSH, mã nguồn kéo về bằng `tar` để quét tại chỗ.
8. Có gộp với skill `ssh-server-report` sẵn có thành một báo cáo "sức khoẻ và bảo mật server" không?
9. `--db-inspect` có nên được phép đọc mật khẩu DB từ `.env` của app (`app-env`), hay chỉ dùng socket nội bộ của root/postgres?
10. Xác minh chủ site (`vibeguard verify`, dùng chung cho `web --verified`, `probe-auth`, `server --public-url`): cách nào là mặc định, file `.well-known` hay DNS `TXT`? Có cho phép bỏ xác minh với `localhost` và domain `.test` khi chạy trên máy dev không?
11. Tên repo và tài khoản GitHub để phát hành (cá nhân hay tổ chức, ví dụ `dangkhoagms/vibeguard`)? Có cần đăng ký tên `vibeguard` trên crates.io và Homebrew sớm để giữ tên không?

---

## 9. Đóng gói: một repo, hai lớp

### Vai trò từng lớp

| | Động cơ (binary Rust) | Bộ não (skill) |
|---|---|---|
| Chạy khi nào | Luôn bật qua hook; CLI; CI; MCP | Khi người dùng gọi `/vibeguard` hoặc nói "kiểm tra bảo mật" |
| Làm gì | Quét nhanh theo luật, hook chặn, khám server và database, `probe-auth`, tra OSV, checksum WordPress | Gọi động cơ lấy `--json`, đọc lại từng lỗi trong ngữ cảnh để bỏ báo nhầm, soi lỗi logic (IDOR, phân quyền, lọt dữ liệu giữa các công ty), giải thích, đề xuất và áp dụng bản sửa khi người dùng đồng ý |
| Tính chất | Cố định, offline, miễn phí, nhanh; giới hạn an toàn viết cứng trong code | Linh hoạt, hiểu ngữ cảnh; tốn token; kết quả có thể khác nhau giữa các lần |
| Không có lớp kia | Vẫn chạy đủ: CLI, CI, hook | Vẫn chạy được ở chế độ "chỉ AI" (đọc luật trong `skill/rules/`), báo rõ là thiếu động cơ nên không có hook, không có `probe-auth` và không khám server |

Nguyên tắc: **việc có giới hạn an toàn** (gửi request ra ngoài, chạy lệnh trên server, đọc database) **chỉ làm qua động cơ**. Skill không tự gõ lệnh SSH hay tự gửi request đăng nhập, mà gọi `vibeguard server` / `vibeguard probe-auth`, để các hàng rào trong code luôn được áp dụng.

### Cấu trúc repo

```
vibeguard/
├── Cargo.toml                    # động cơ Rust
├── src/                          # như mục 3
├── rules-data/                   # mẫu regex, danh sách — nhúng vào binary
├── tests/fixtures/
│
├── skill/                        # nguồn duy nhất của skill, dùng chung cho mọi agent
│   ├── SKILL.md                  # quy trình: gọi động cơ → kiểm lại → soi logic → báo cáo → đề xuất sửa
│   ├── rules/                    # luật dạng markdown cho AI đọc (giải thích, ví dụ sai/đúng theo nền tảng)
│   │   ├── auth.md  secrets.md  supabase.md  wordpress.md  server.md  database.md
│   │   └── stacks/  nextjs.md  laravel.md  django.md  express.md  flask.md ...
│   ├── references/
│   │   ├── auth-standard.md      # bảng chuẩn mục 4.8
│   │   ├── logic-review.md       # hướng dẫn soi IDOR, phân quyền, nhiều công ty
│   │   └── report-format.md      # mẫu báo cáo tiếng Việt, phiếu chấm đăng nhập
│   └── VERSION
│
├── plugin/                       # plugin Claude Code
│   ├── .claude-plugin/plugin.json
│   ├── skills/vibeguard -> ../../skill  (sao chép khi build bản phát hành)
│   ├── hooks/hooks.json          # PreToolUse: Write|Edit|MultiEdit|Bash → vibeguard hook
│   ├── .mcp.json                 # vibeguard mcp
│   └── bin/vibeguard             # script bọc: tìm binary đã cài, chưa có thì hướng dẫn cài
│
├── .claude-plugin/marketplace.json   # để cài bằng /plugin marketplace add <owner>/vibeguard
├── scripts/
│   ├── install.sh                # cài binary + chép skill cho Claude Code / Codex / Antigravity
│   └── sync-skill.sh             # đồng bộ skill/ sang các thư mục của từng agent
├── docs/  README.md  README.vi.md  DESIGN.md
└── .github/workflows/
    ├── ci.yml                    # test Rust, fixtures, kiểm skill không lệch luật với động cơ
    └── release.yml               # build binary 5 nền tảng + đóng gói plugin + checksum
```

### Một nguồn luật cho cả hai lớp

Luật được khai báo một lần trong `rules-data/*.toml`: ID, mức độ, nền tảng áp dụng, tiêu đề, "vì sao nguy hiểm", cách sửa theo từng nền tảng. Từ đó:
- động cơ nhúng file này vào binary để quét và in báo cáo;
- script build sinh ra `skill/rules/*.md` cho AI đọc, nên ID và mức độ ở hai lớp luôn khớp nhau;
- CI báo lỗi nếu ai đó sửa tay `skill/rules/` mà lệch với `rules-data/`.

Phần **chỉ skill mới có** (hướng dẫn soi lỗi logic, cách kiểm lại để bỏ báo nhầm) viết tay trong `skill/references/`.

### Quy trình của skill (`SKILL.md`)

1. Kiểm động cơ đã cài chưa (`vibeguard --version`). Chưa có thì hướng dẫn cài, hoặc chạy chế độ "chỉ AI".
2. Chạy `vibeguard scan <phạm vi> --json` (thêm `--focus auth`, `server`, `probe-auth` theo yêu cầu).
3. Với mỗi lỗi có confidence Medium: đọc code xung quanh, lần theo dữ liệu (nguồn L1 theo nền tảng, mục 4.7), rồi giữ, hạ mức hoặc bỏ, có ghi lý do.
4. Soi thêm lỗi logic theo `references/logic-review.md`: IDOR, thiếu kiểm quyền sở hữu, lọt dữ liệu giữa các công ty, đường phụ bỏ qua kiểm quyền.
5. Viết báo cáo theo `references/report-format.md` vào `vibeguard-reports/`, kèm phiếu chấm đăng nhập.
6. Đề xuất bản sửa theo 3 mức. **Chỉ sửa file khi người dùng đồng ý**, và sau khi sửa thì chạy lại động cơ để xác nhận.

### Cài đặt

| Cách | Lệnh | Được gì |
|---|---|---|
| Plugin Claude Code | `/plugin marketplace add <owner>/vibeguard` rồi `/plugin install vibeguard` | Skill, hook, MCP; script bọc nhắc cài binary nếu chưa có |
| Binary | `brew install vibeguard`, `cargo install vibeguard`, hoặc tải từ GitHub Releases | CLI, CI, khám server |
| Skill cho Codex / Antigravity | `scripts/install.sh` | Chép `skill/` vào thư mục skill của từng agent |
| CI | GitHub Action `vibeguard/action` (v0.4) | Chặn merge khi còn lỗi 🔴 |

**Về việc tải binary:** script bọc trong plugin **không tự tải và chạy binary** từ mạng. Nó chỉ tìm binary đã cài và in lệnh cài nếu thiếu, để người dùng tự quyết định. Bản phát hành có file `SHA256SUMS` để kiểm tra.

### Phiên bản

Động cơ, skill và plugin dùng **chung một số phiên bản** và phát hành cùng lúc. Skill ghi phiên bản động cơ tối thiểu cần có; nếu binary cũ hơn thì nhắc cập nhật. Báo cáo ghi cả hai phiên bản.

---

## 10. Tiết kiệm token

Nguyên tắc: **quét bằng máy (động cơ, script), AI chỉ phán xét phần máy không chắc.** Chạy riêng động cơ (CLI, hook, CI, khám server) tốn 0 token.

| Cách | Cụ thể |
|---|---|
| AI không đọc cả repo | Động cơ trả JSON gọn; mỗi lỗi kèm gói ngữ cảnh cắt sẵn (thân hàm, nguồn dữ liệu, middleware) nên AI không cần `grep` hay mở file |
| Chỉ gửi lỗi cần phán xét | Lỗi confidence High và Low/Info đi thẳng vào báo cáo; chỉ lỗi Medium gửi cho AI. Lỗi lặp cùng kiểu gom thành 1 mẫu + danh sách vị trí. `--max-review N` giới hạn số lỗi gửi cho AI |
| Soi logic có mục tiêu | Động cơ xuất bảng route (method, middleware đăng nhập, lấy bản ghi theo `id`, có lọc theo chủ sở hữu không); AI chỉ mở các route đáng ngờ |
| Skill nạp từng phần | `SKILL.md` ≤ 150 dòng; chỉ nạp file luật của nền tảng vừa nhận diện; phần "vì sao nguy hiểm, cách sửa" đã có trong output của động cơ nên AI không đọc lại |
| Máy viết báo cáo | `--out report.md` do động cơ sinh; AI chỉ viết thêm mục ngắn "Kiểm lại bằng AI". Sửa đơn giản thì động cơ sinh sẵn diff |
| Không quét lại | Cache theo hash file (`.vibeguard/cache`); baseline cho lỗi đã chấp nhận; dùng hằng ngày với `--staged`/`--changed` |
| Hook và MCP gọn | Hook chỉ tốn token khi chặn (1–2 dòng lý do); MCP giữ 4–5 tool với mô tả ngắn vì schema được nạp vào mọi phiên; `--compact` bỏ màu và câu chữ thừa |
| Model rẻ cho việc đơn giản | Nếu agent cho phép: sàng lọc lỗi Medium bằng model nhỏ, chỉ soi logic và sửa phức tạp mới dùng model lớn |
| Server, database | Động cơ tự đọc cấu hình và kết luận; không bao giờ đưa nguyên `nginx.conf`, `pg_hba.conf`, output `ss` cho AI |

Cờ mới cho `scan`: `--compact`, `--max-review N`, `--changed`, `--baseline FILE`, `--no-cache`.

Ước lượng thô, chưa đo, cho dự án khoảng 200 file:
- skill thuần để AI tự đọc code: hàng trăm nghìn token;
- vibeguard có kiểm lại bằng AI: khoảng 10–30 nghìn token;
- quét lại sau khi đổi vài file: dưới 5 nghìn token.

Chỉ tiêu này sẽ được đo bằng bộ fixtures (mục 7) trước khi phát hành.

---

## Tham khảo
- [vbsec](https://github.com/tanviet12/vbsec): skill quét bảo mật bằng AI, 30 rule, giấy phép MIT
- [Railgun](https://github.com/douglance/railgun), [Agent Guard](https://github.com/JeongJaeSoon/agent-guard), [secure-dev-guardrails](https://github.com/eranw2000/secure-dev-guardrails), [claude-code-guardrails](https://github.com/Stiwall/claude-code-guardrails)
- [Vibe Coding Security Report, 08/2026](https://vibe-eval.com/updates/vibe-coding-security-monthly-aug-2026/)
- [Next.js May 2026 security release](https://vercel.com/changelog/next-js-may-2026-security-release)
- [Shai-Hulud worm, The Hacker News](https://thehackernews.com/2026/04/self-propagating-supply-chain-worm.html) · [CSA: slopsquatting](https://labs.cloudsecurityalliance.org/research/csa-research-note-npm-ai-slopsquatting-rat-infostealer-20260/)
- [TrapDoor: Unicode ẩn trong CLAUDE.md](https://letsdatascience.com/blog/trapdoor-claude-md-cursorrules-zero-width-unicode)
