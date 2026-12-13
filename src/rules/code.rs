//! 4.3 Lỗi code phổ biến cho JS/TS, Python, PHP. Dò theo mẫu, chưa lần theo dữ liệu:
//! confidence High khi có nguồn input người dùng gần đó (cùng hàm, xấp xỉ bằng cửa sổ dòng), còn lại Medium.

use super::FileCtx;
use super::util::{is_client_file, is_comment, is_js, snippet, user_input_near_in};
use crate::finding::Confidence;
use crate::ruledb::Hit;
use crate::walk::SourceFile;
use regex::Regex;
use std::sync::LazyLock;

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).unwrap());
    };
}

const SQL_KW: &str = r"(?i:\bselect\b[^`'\x22]*\bfrom\b|\binsert\s+into\b|\bupdate\s+\w+\s+set\b|\bdelete\s+from\b)";

// JS: template literal có ${} và từ khoá SQL, không phải tagged template (sql`…`, $queryRaw`…` an toàn).
re!(JS_SQL_TEMPLATE, &format!(r"(^|[^\w$`.])`[^`]*{SQL_KW}[^`]*\$\{{"));
re!(JS_SQL_TEMPLATE2, &format!(r"(^|[^\w$`.])`[^`]*\$\{{[^`]*{SQL_KW}"));
// Chuỗi SQL rồi `+ biến`.
re!(SQL_STR_CONCAT, &format!(r#"["'][^"']*{SQL_KW}[^"']*["']\s*\+\s*[\w(]"#));
re!(JS_UNSAFE_RAW, r"\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(|\.raw\s*\(\s*`[^`]*\$\{|sequelize\.query\s*\(\s*`[^`]*\$\{");
// Python
re!(PY_SQL_FSTRING, &format!(r#"\b(?:execute|executemany|raw|text|read_sql)\s*\(\s*f["'][^"']*{SQL_KW}"#));
re!(PY_SQL_FSTRING_ANY, &format!(r#"\bf["'][^"']*{SQL_KW}[^"']*\{{"#));
re!(PY_SQL_PERCENT, &format!(r#"["'][^"']*{SQL_KW}[^"']*["']\s*(?:%\s*[\w(]|\.format\()"#));
// PHP (ngoài $wpdb: WordPress có luật riêng)
re!(PHP_SQL_INTERP, &format!(r#"(?:mysqli_query|mysql_query|->query|->exec|pg_query)\s*\([^;]*"[^"]*{SQL_KW}[^"]*\$\w"#));
re!(PHP_SQL_CONCAT, &format!(r#"(?:mysqli_query|mysql_query|->query|->exec|pg_query)\s*\([^;]*["'][^"']*{SQL_KW}[^"']*["']\s*\.\s*\$"#));
re!(PHP_SQL_VAR_BUILD, &format!(r#"\$\w+\s*=\s*["'][^"']*{SQL_KW}[^;]*(?:["']\s*\.\s*\$_(?:GET|POST|REQUEST|COOKIE)|\{{?\$_(?:GET|POST|REQUEST))"#));

re!(JS_EVAL, r"(?:^|[^.\w$])(?:eval\s*\(\s*[^)\s]|new\s+Function\s*\()");
re!(JS_EVAL_LITERAL, r#"(?:^|[^.\w$])eval\s*\(\s*["'`][^"'`$]*["'`]\s*\)"#);
re!(PY_EVAL, r#"(?:^|[^.\w])(?:eval|exec)\s*\(\s*[^)"'\s]"#);
re!(PHP_EVAL, r"(?:^|[^>\w$])(?:eval|assert|create_function)\s*\(\s*[^)\s'\x22]");
re!(PHP_BACKDOOR, r"(?i)eval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|stripslashes)\s*\(");

re!(JS_EXEC_TEMPLATE, r"\b(?:exec|execSync|spawnSync|spawn)\s*\(\s*`[^`]*\$\{");
re!(JS_EXEC_CONCAT, r#"\b(?:exec|execSync)\s*\(\s*["'][^"']*["']\s*\+"#);
re!(JS_SHELL_TRUE, r"\b(?:spawn|spawnSync|execFile)\s*\([^)]*shell\s*:\s*true");
re!(PY_SHELL_TRUE, r"\bsubprocess\.\w+\s*\((?:[^)]*)shell\s*=\s*True");
re!(PY_SHELL_DYNAMIC_ARG, r#"\bsubprocess\.\w+\s*\(\s*(?:f["']|[A-Za-z_][\w.]*\s*[,)+]|["'][^"']*["']\s*(?:\+|%|\.format))"#);
re!(PY_OS_SYSTEM, r#"\bos\.(?:system|popen)\s*\(\s*(?:f["']|[A-Za-z_]|["'][^"']*["']\s*(?:\+|%|\.format))"#);
re!(PHP_CMD, r#"(?:^|[^>\w$])(?:system|shell_exec|exec|passthru|popen|proc_open)\s*\(\s*(?:\$|["'][^"']*["']\s*\.\s*\$|"[^"]*\$\w)"#);
re!(PHP_BACKTICK, r"`[^`]*\$\w+[^`]*`");

re!(XSS_REACT, r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]*)");
re!(XSS_INNER, r#"\.(?:innerHTML|outerHTML)\s*[+]?=\s*([^;]+)"#);
re!(XSS_DOCWRITE, r#"\bdocument\.write(?:ln)?\s*\(\s*[^"'`)]"#);
re!(XSS_VHTML, r#"\bv-html\s*=\s*"([^"]+)""#);
re!(XSS_SVELTE, r"\{@html\s+([^}]+)\}");

re!(CORS_ORIGIN_STAR, r#"origin\s*:\s*(?:["']\*["']|true)"#);
re!(CORS_CREDENTIALS, r"credentials\s*:\s*true");
re!(CORS_HEADER_STAR, r#"Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*["']"#);
re!(CORS_HEADER_CRED, r#"Access-Control-Allow-Credentials["']?\s*[,:]\s*["']true["']"#);
re!(PY_CORS_STAR, r#"allow_origins\s*=\s*\[\s*["']\*["']\s*\]"#);
re!(PY_CORS_CRED, r"allow_credentials\s*=\s*True|supports_credentials\s*=\s*True");

re!(TLS_OFF, r#"NODE_TLS_REJECT_UNAUTHORIZED["']?\s*\]?\s*[=:]\s*["']?0|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b|CURLOPT_SSL_VERIFYHOST\s*,\s*(?:false|0)\b|InsecureSkipVerify\s*:\s*true|ssl\._create_unverified_context|CERT_NONE\b|'verify'\s*=>\s*false"#);

re!(PY_VERIFY_FALSE, r"\bverify\s*=\s*False\b");
re!(JWT_ALG_NONE, r#"(?i)algorithms?["']?\s*[:=]\s*\[?[^\]\n]*["']none["']"#);
re!(JS_JWT_DECODE, r"\bjwt\.decode\s*\(");
re!(PY_JWT_NOVERIFY, r#"jwt\.decode\s*\([^)]*(?:["']verify_signature["']\s*:\s*False|verify\s*=\s*False)"#);

re!(WEAK_HASH, r#"(?i)\bmd5\s*\(|\bsha1\s*\(|createHash\s*\(\s*["'](?:md5|sha1)["']|hashlib\.(?:md5|sha1)\s*\(|CryptoJS\.(?:MD5|SHA1)\s*\(|hash\s*\(\s*["'](?:md5|sha1)["']"#);
re!(PASSWORD_WORD, r"(?i)pass(?:word|wd)?\b|\bpwd\b|mat_?khau|matkhau");

fn conf(high: bool) -> Confidence {
    if high { Confidence::High } else { Confidence::Medium }
}

pub fn check(f: &SourceFile, ctx: &FileCtx, out: &mut Vec<Hit>) {
    let ext = f.ext();
    let js = is_js(&ext) || ext == "html" || ext == "htm";
    let py = ext == "py";
    let php = ext == "php" || ext == "phtml";
    if !(js || py || php) {
        return;
    }
    if f.name().ends_with(".min.js") {
        return;
    }
    let lines: Vec<&str> = f.content.lines().collect();
    let has_child_process = f.content.contains("child_process") || f.content.contains("execa") || f.content.contains("shelljs");
    let client = js && is_client_file(f, ctx.is_vite());
    let sources = ctx.input_sources();

    // CORS: cần nhìn cả file (origin '*' và credentials true thường nằm ở hai dòng).
    let mut cors_line: Option<usize> = None;
    if js && f.content.contains("cors") || js && f.content.contains("Access-Control") || py || php {
        let star = lines.iter().position(|l| {
            CORS_ORIGIN_STAR.is_match(l) || CORS_HEADER_STAR.is_match(l) || PY_CORS_STAR.is_match(l)
        });
        let cred = f.content.lines().any(|l| CORS_CREDENTIALS.is_match(l) || CORS_HEADER_CRED.is_match(l) || PY_CORS_CRED.is_match(l));
        if let Some(i) = star
            && cred
        {
            cors_line = Some(i);
        }
    }
    if let Some(i) = cors_line {
        out.push(Hit::new("CODE-CORS-WILDCARD", &f.rel, Some(i as u32 + 1), snippet(lines[i])));
    }

    for (i, line) in lines.iter().enumerate() {
        if is_comment(line, &ext) {
            continue;
        }
        let ln = Some(i as u32 + 1);
        let user = || user_input_near_in(&lines, i, 10, &sources);
        let push = |out: &mut Vec<Hit>, id: &'static str, c: Confidence| {
            out.push(Hit::new(id, &f.rel, ln, snippet(line)).conf(c));
        };

        // CODE-SQLI-CONCAT
        let sqli = if js {
            JS_SQL_TEMPLATE.is_match(line) || JS_SQL_TEMPLATE2.is_match(line) || SQL_STR_CONCAT.is_match(line) || JS_UNSAFE_RAW.is_match(line)
        } else if py {
            PY_SQL_FSTRING.is_match(line) || PY_SQL_FSTRING_ANY.is_match(line) || PY_SQL_PERCENT.is_match(line) || SQL_STR_CONCAT.is_match(line)
        } else {
            !line.contains("$wpdb")
                && (PHP_SQL_INTERP.is_match(line) || PHP_SQL_CONCAT.is_match(line) || PHP_SQL_VAR_BUILD.is_match(line))
        };
        if sqli && !client {
            let direct = line.contains("$_GET") || line.contains("$_POST") || line.contains("$_REQUEST") || line.contains("req.");
            push(out, "CODE-SQLI-CONCAT", conf(direct || user()));
        }

        // CODE-EVAL
        if js && JS_EVAL.is_match(line) && !JS_EVAL_LITERAL.is_match(line) {
            push(out, "CODE-EVAL", conf(user()));
        } else if py && PY_EVAL.is_match(line) && !line.contains("literal_eval") {
            push(out, "CODE-EVAL", conf(user()));
        } else if php && (PHP_BACKDOOR.is_match(line) || PHP_EVAL.is_match(line)) {
            let backdoor = PHP_BACKDOOR.is_match(line) || line.contains("$_POST") || line.contains("$_GET") || line.contains("$_REQUEST");
            let h = Hit::new("CODE-EVAL", &f.rel, ln, snippet(line)).conf(conf(backdoor || user()));
            out.push(if backdoor { h.severity(crate::finding::Severity::Critical).note("dạng backdoor/webshell") } else { h });
        }

        // CODE-CMD-INJECTION
        let cmd = if js {
            has_child_process && (JS_EXEC_TEMPLATE.is_match(line) || JS_EXEC_CONCAT.is_match(line) || JS_SHELL_TRUE.is_match(line))
        } else if py {
            (PY_SHELL_TRUE.is_match(line) && PY_SHELL_DYNAMIC_ARG.is_match(line)) || PY_OS_SYSTEM.is_match(line)
        } else {
            PHP_CMD.is_match(line) || (PHP_BACKTICK.is_match(line) && !line.contains("SELECT") && !line.contains("`id`"))
        };
        if cmd {
            push(out, "CODE-CMD-INJECTION", conf(user()));
        }

        // CODE-XSS-SINK
        if js {
            let sink = if let Some(c) = XSS_REACT.captures(line) {
                Some(c[1].to_string())
            } else if let Some(c) = XSS_INNER.captures(line) {
                Some(c[1].to_string())
            } else if let Some(c) = XSS_VHTML.captures(line) {
                Some(c[1].to_string())
            } else if let Some(c) = XSS_SVELTE.captures(line) {
                Some(c[1].to_string())
            } else if XSS_DOCWRITE.is_match(line) {
                Some(String::from("x"))
            } else {
                None
            };
            if let Some(expr) = sink {
                let e = expr.trim();
                let literal_only = (e.starts_with('"') || e.starts_with('\'') || (e.starts_with('`') && !e.contains("${")))
                    && !e.contains('+');
                let sanitized = e.contains("sanitize") || e.contains("DOMPurify") || e.contains("escape");
                let empty = e.is_empty() || e == "''" || e == "\"\"" || e == "``";
                if !literal_only && !sanitized && !empty {
                    push(out, "CODE-XSS-SINK", conf(user()));
                }
            }
        }

        // CODE-TLS-OFF
        let py_verify_off = py && PY_VERIFY_FALSE.is_match(line) && !line.contains("jwt");
        if TLS_OFF.is_match(line) || py_verify_off {
            push(out, "CODE-TLS-OFF", Confidence::High);
        }

        // CODE-JWT-NOVERIFY
        if JWT_ALG_NONE.is_match(line) && f.content.to_ascii_lowercase().contains("jwt") {
            push(out, "CODE-JWT-NOVERIFY", Confidence::High);
        } else if py && PY_JWT_NOVERIFY.is_match(line) {
            push(out, "CODE-JWT-NOVERIFY", Confidence::High);
        } else if js && !client && JS_JWT_DECODE.is_match(line) && f.content.contains("jsonwebtoken") && !f.content.contains("jwt.verify") {
            push(out, "CODE-JWT-NOVERIFY", Confidence::Medium);
        }

        // CODE-WEAK-HASH: chỉ khi băm mật khẩu
        if WEAK_HASH.is_match(line) && PASSWORD_WORD.is_match(line) {
            push(out, "CODE-WEAK-HASH", Confidence::High);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(rel: &str, c: &str) -> Vec<&'static str> {
        let mut out = Vec::new();
        check(&SourceFile::new(rel, c), &FileCtx::none(), &mut out);
        out.iter().map(|h| h.rule_id).collect()
    }

    #[test]
    fn sqli() {
        assert_eq!(ids("api/u.js", "db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)"), ["CODE-SQLI-CONCAT"]);
        assert_eq!(ids("api/u.js", "db.query(\"SELECT * FROM users WHERE id = \" + id)"), ["CODE-SQLI-CONCAT"]);
        assert!(ids("api/u.js", "await sql`SELECT * FROM users WHERE id = ${id}`").is_empty());
        assert!(ids("api/u.js", "prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`").is_empty());
        assert!(ids("api/u.js", "db.query('SELECT * FROM users WHERE id = $1', [id])").is_empty());
        assert_eq!(ids("app.py", "cur.execute(f\"SELECT * FROM users WHERE id = {uid}\")"), ["CODE-SQLI-CONCAT"]);
        assert_eq!(ids("app.py", "cur.execute(\"SELECT * FROM users WHERE id = %s\" % uid)"), ["CODE-SQLI-CONCAT"]);
        assert!(ids("app.py", "cur.execute(\"SELECT * FROM users WHERE id = %s\", (uid,))").is_empty());
        assert_eq!(ids("a.php", "$r = mysqli_query($c, \"SELECT * FROM users WHERE id = $id\");"), ["CODE-SQLI-CONCAT"]);
        assert!(ids("a.php", "$wpdb->query(\"DELETE FROM t WHERE id = $id\");").is_empty());
    }

    #[test]
    fn eval_and_cmd() {
        assert_eq!(ids("api/a.js", "eval(req.body.code)"), ["CODE-EVAL"]);
        assert!(ids("train.py", "model.eval()").is_empty());
        assert!(ids("api/a.js", "page.evaluate(() => 1)").is_empty());
        assert_eq!(ids("x.php", "eval(base64_decode($_POST['x']));"), ["CODE-EVAL"]);
        assert_eq!(
            ids("api/a.js", "const { exec } = require('child_process');\nexec(`convert ${req.query.f} out.png`)"),
            ["CODE-CMD-INJECTION"]
        );
        assert_eq!(ids("a.py", "subprocess.run(f\"ls {path}\", shell=True)"), ["CODE-CMD-INJECTION"]);
        assert!(ids("a.py", "subprocess.run([\"ls\", path])").is_empty());
        assert_eq!(ids("a.php", "system($_GET['cmd']);"), ["CODE-CMD-INJECTION"]);
    }

    #[test]
    fn xss_tls_jwt_hash() {
        assert_eq!(ids("c/A.tsx", "<div dangerouslySetInnerHTML={{ __html: post.body }} />"), ["CODE-XSS-SINK"]);
        assert!(ids("c/A.tsx", "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(post.body) }} />").is_empty());
        assert!(ids("c/a.js", "el.innerHTML = '';").is_empty());
        assert_eq!(ids("s.js", "https.request({ rejectUnauthorized: false })"), ["CODE-TLS-OFF"]);
        assert_eq!(ids("s.py", "requests.get(url, verify=False)"), ["CODE-TLS-OFF"]);
        assert_eq!(ids("s.js", "const jwt = require('jsonwebtoken'); jwt.verify(t, k, { algorithms: ['none'] })"), ["CODE-JWT-NOVERIFY"]);
        assert_eq!(ids("s.py", "jwt.decode(t, options={\"verify_signature\": False})"), ["CODE-JWT-NOVERIFY"]);
        assert_eq!(ids("u.php", "$hash = md5($password);"), ["CODE-WEAK-HASH"]);
        assert!(ids("u.php", "$etag = md5($content);").is_empty());
    }

    #[test]
    fn cors() {
        assert_eq!(ids("server.js", "app.use(cors({\n  origin: '*',\n  credentials: true\n}))"), ["CODE-CORS-WILDCARD"]);
        assert!(ids("server.js", "app.use(cors({ origin: '*' }))").is_empty());
        assert_eq!(ids("main.py", "app.add_middleware(CORSMiddleware, allow_origins=[\"*\"], allow_credentials=True)"), ["CODE-CORS-WILDCARD"]);
    }
}
