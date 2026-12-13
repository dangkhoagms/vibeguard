# vibeguard — security scanner for vibe-coded and AI-generated apps

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE) ![Rust](https://img.shields.io/badge/Rust-2024-orange.svg)

**English** · [Tiếng Việt](README.vi.md)

**vibeguard** is a fast, offline security scanner (SAST) for apps built with AI coding tools such as Claude Code, Cursor, Lovable, Bolt and v0. It catches the mistakes AI-generated code ships with most often: leaked API keys, Supabase tables without Row Level Security, open Firebase rules, SQL injection, XSS, missing auth checks on API routes, and hacked WordPress sites. Reports are plain-language, in **English or Vietnamese**, with a fix for every finding.

Written in Rust, a single binary with no runtime. Rule results are deterministic and the scan needs no AI tokens.

> **Status: v0.1 in progress.** Working today: `scan` (source code, folders, `.zip`, git pre-commit), `web` (external website scan), `verify`, `rules`, `explain`. Planned: login/session review, Linux server and database checks, Claude Code hooks, MCP server. See the full design in [DESIGN.md](DESIGN.md) (Vietnamese).

## What it finds

### Leaked secrets and API keys
- OpenAI, Anthropic, AWS, Stripe live keys, GitHub tokens, Slack, SendGrid, Telegram bot tokens, private keys, hard-coded passwords, high-entropy strings.
- Secrets exposed to the browser through `NEXT_PUBLIC_`, `VITE_`, `NUXT_PUBLIC_` or SvelteKit `PUBLIC_` variables.
- Supabase `service_role` keys in client code, and `.env` / `wp-config.php` files committed to git.

### Supabase and Firebase misconfiguration
- Tables with RLS disabled, RLS enabled with no policy, `USING (true)` write policies open to `anon`.
- `SECURITY DEFINER` functions callable by anyone or missing `search_path`.
- Firestore / Storage / Realtime Database rules with `allow write: if true`.

### Framework-aware rules (platform and version auto-detected, monorepo ready)
| Platform | Examples |
|---|---|
| **Next.js** | Server Actions and route handlers that write without `auth()`, auth only in middleware, client components importing server secrets or Prisma, Next.js versions affected by CVE-2026-44575 |
| **React / Vue SPA (Vite)** | Role checks only in the browser, tokens in `localStorage`, production source maps |
| **Express / Fastify / NestJS** | NoSQL injection, path traversal, `express.static` serving the project root, weak sessions, no rate limit on login, missing guards |
| **Laravel / PHP** | `APP_DEBUG=true` in production, raw SQL, mass assignment, `{!! !!}` XSS, routes outside `auth` middleware, debug tools in production, mysqli SQLi, file include, unsafe uploads |
| **Django / Flask / FastAPI** | `DEBUG=True`, hard-coded `SECRET_KEY`, raw SQL, `mark_safe`, `csrf_exempt`, DRF `AllowAny`, Jinja SSTI, Werkzeug debugger, open `/docs`, CORS `*` with credentials |
| **Nuxt, SvelteKit, Rails, Spring Boot, ASP.NET Core, Go, static sites** | Public secrets, unauthenticated endpoints, `permit!`, open Actuator / H2 console, `FromSqlRaw`, `InsecureSkipVerify` |

### WordPress security and malware scanner
- **Plugin and theme code:** `$wpdb` queries without `prepare`, `wp_ajax_nopriv_` handlers that change data, REST routes without `permission_callback`, missing `current_user_can` and nonce checks, unescaped output, `unserialize` / `extract` on user input.
- **Integrity:** compares every core file and every wordpress.org plugin with the official checksums for its exact version, then flags modified files and files that don't belong.
- **Malware:** webshells, `eval(base64_decode(...))`, PHP files in `wp-content/uploads`.
- **Site config:** debug mode on, public `debug.log`, default salts, backups in the web root.
- **Database dump (`--db backup.sql`):** lists admin accounts, flags injected scripts and a hijacked `siteurl`. It only reads the file and never connects to a database.

### Website scan from the outside (`vibeguard web`)
- Checks HTTPS and TLS, security headers, cookies, mixed content, outdated JavaScript libraries and secrets in public JS bundles.
- Detects exposed Supabase anon access and Firebase configs.
- **Level 1 is passive:** it only fetches what a normal visitor sees and respects `robots.txt` and rate limits.
- **Level 2 is active and runs only on sites you have verified you own:** exposed `.env`/`.git`/backups, directory listing, open database REST endpoints, CORS and DB ports.

## Install

```bash
git clone https://github.com/dangkhoagms/vibeguard
cd vibeguard
cargo build --release
```

## Usage

```bash
vibeguard scan .                          # scan a project folder, a single file or a .zip
vibeguard scan --staged                   # pre-commit: scan only what is staged in git
vibeguard scan ./site --db backup.sql     # WordPress site plus its database dump
vibeguard web https://example.com         # passive external scan
vibeguard verify https://example.com      # prove you own the site, then:
vibeguard web https://example.com --verified
vibeguard rules                           # list every rule
vibeguard explain SUPA-RLS-DISABLED       # what a rule means and how to fix it
```

### Options
- `--lang en|vi` sets the report language.
- `--out report.md` writes a Markdown report.
- `--json` outputs JSON for CI.
- `--fail-on high` sets the exit-code threshold (`0` = pass, `1` = findings at or above the threshold).

### Configuration
A `.vibeguard.toml` file in the project disables rules, excludes paths or ignores specific findings, and every ignore must include a reason.

### Use in CI / pre-commit
- Run `vibeguard scan . --json --fail-on high` in your pipeline.
- Use `vibeguard scan --staged` as a git pre-commit hook.

## Privacy and safety
- Source code never leaves your machine.
- **WordPress checksums:** the only network call `scan` makes. It sends just the WordPress version and plugin names to wordpress.org, results are cached in `~/.vibeguard/cache`, and `--offline` turns it off.
- Evidence in reports is masked: only the first and last 4 characters of a secret, and never emails or password hashes from database dumps.
- `vibeguard web` never sends attack payloads, never uses secrets it finds, and runs active checks only on sites you have verified.

## How it works
- **Engine (this repo, Rust):** a fast, deterministic rule engine. It detects the framework and version for each subfolder, runs the rules that match, and writes a scored report with a PASS / NEEDS_FIX / FAIL verdict.
- **AI layer (planned):** a Claude Code skill and MCP server. They read the engine's JSON output, filter false positives, look for logic bugs such as IDOR, and propose fixes.

## Contributing
Rules live in [`rules-data/rules.toml`](rules-data/rules.toml), with bilingual titles and fixes, and in `src/rules`, `src/stacks` and `src/wordpress`. Every rule has fixtures in `tests/fixtures`, including a set of safe code that must never be flagged. Run `cargo test`.

## License
[MIT](LICENSE) © 2026 dangkhoagms
