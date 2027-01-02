# urlbinder

[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)](#installation)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**urlbinder** is a fast, zero-dependency Go recon CLI that extracts endpoints, routes, and asset references from JavaScript, HTML, Source Maps (`.map`), `robots.txt`, and `sitemap.xml`, then binds every discovered path into a canonical full URL—without minified-code noise or out-of-scope request leaks.

> **Authorized Testing Only:** Only run `urlbinder` against targets and scopes you have explicit written permission to test.

---

## Key Features

- **Real JS Lexer (Not Blind Regex):** Extracts string literals, template literals (`` `/api/v1/users/${id}` `` -> `/api/v1/users/{param}`), and simple `+` string concatenations (`"/api/" + "v1/" + "users"`, `"/users/" + id + "/settings"`, `e.p + "chunks/app.js"`), while accurately skipping comments and regex literals (including `.return / 2` property access edge cases).
- **Noise-Free Filtering & Category Tagging:** Drops MIME types (while keeping real files like `image/logo.png`), timezones, date formats, numeric ratios, base64 blobs, `node_modules/` internals, XML namespaces, and pure `{param}` placeholders. Tags every finding as `api`, `js`, `sourcemap`, `config`, `asset`, `document`, `url`, or `other`.
- **Smart URL Binding:** Respects HTML `<base href>`, Webpack `publicPath` (`__webpack_public_path__` / `e.p`), Vite/Webpack path overlaps (`assets/x.css` against `/app/assets/index.js` -> `/app/assets/x.css`), bare sibling filenames (even with `/` in query strings), `./` & `../` traversal, and `-base` overrides.
- **Strict Scope & Credential Safety:**
  - **Blocks out-of-scope redirects by default** (zero packets leave scope unless `-follow-oos` is explicitly passed).
  - **Host-bound custom headers:** Automatically binds `-H` headers to single-host targets, supports per-host syntax (`-H "api.target.tld|Authorization: Bearer ..."` and `-header-host`), strips unauthorized headers on cross-host redirects, and refuses to leak sensitive auth headers (`Cookie`, `Authorization`, `X-Api-Key`, etc.) across multiple distinct hosts.
- **Duplicate & Noise Elimination (Fast on Large Lists):**
  - **Automatic SHA-256 response body deduplication** (ON by default; disable with `-no-dedup`): if 100 URLs return the same SPA fallback `index.html`, soft-404 page, or identical JS bundle, `urlbinder` lexes/extracts it **once** and marks duplicates as `[SKIPPED: duplicate response of ...]` in the tree log instead of re-parsing every copy.
  - **Redirect-target deduplication:** multiple URLs redirecting to the same page (e.g. `/login` with rotating CSRF tokens) are extracted once.
  - **Strict HTTP 200 body scanning & binary media skip:** skips `404`/`405`/non-200 error pages, empty bodies, and binary media (`image/*` except SVG, `video/*`, `audio/*`, `font/*`, `pdf`/`zip`/`wasm`) before parsing, with `-no-redirects` available to skip `3xx` redirects completely.
- **Deep Coverage:** Recursive in-scope JS crawling (`-d`), source map discovery & parsing (`-sourcemaps`, including inline `data:` base64 maps, `//# sourceMappingURL`, `SourceMap`/`X-SourceMap` headers, and `sourcesContent`), `robots.txt` + `sitemap.xml` harvesting (`-robots`), and `stdin` pipeline support.
- **Pipeline-Ready Output & Discovery Tree Logs:** Deterministically sorted output in plain text, `-silent` mode (for piping into `httpx`/`nuclei`), or `-jsonl` (with `source`, `raw_path`, `category`, `depth`, `in_scope`, and optional `-probe` HTTP status/length/content-type). Every run automatically writes a box-drawing `.tree.log` file showing exact provenance (which URL or local file collected each raw path -> bound URL) and crawl depth!

---

## Binding Rules

Given source file `https://target.tld/app/assets/index.js`:

| Discovered Path | Bound URL |
|---|---|
| `assets/x.css` | `https://target.tld/app/assets/x.css` |
| `./chunk.js`, `chunk.js` | `https://target.tld/app/assets/chunk.js` |
| `/api/trips` | `https://target.tld/api/trips` |
| `api/v1/users` | `https://target.tld/api/v1/users` (or `<base>/api/v1/users` with `-base`) |
| `//cdn.host/x.js` | `https://cdn.host/x.js` |
| `https://api.host/v1` | `https://api.host/v1` |

---

## Installation

### `go install` (Linux / Kali / macOS / Windows)

```bash
go install github.com/flysand-ZR-7/urlbinder@latest
```

Make sure `$HOME/go/bin` is in your `PATH`:

```bash
export PATH="$PATH:$(go env GOPATH)/bin"
```

### Build from Source

```bash
git clone https://github.com/flysand-ZR-7/urlbinder.git
cd urlbinder
go build -ldflags "-s -w" -o urlbinder .
```

---

## Usage Examples

```bash
# Single JS or HTML URL
urlbinder -u https://target.tld/app/assets/index.js

# Offline local file mode (for WAF/Akamai/Cloudflare-protected bundles saved from browser or Burp)
urlbinder -f index.js -src https://target.tld/app/assets/index.js -o bound.txt

# Strict keyword scope limit (only scan/fetch/crawl/probe hosts containing "groww" or "assets")
urlbinder -l all_urls.txt --inscope groww,assets -d 2 -o groww_bound.txt

# CDN-hosted JS bundle (e.g. Next.js on assets/cdn host): bind app/API routes to main origin & show only live endpoints
urlbinder -u https://assets.target.tld/_next/static/chunks/main.js -origin https://target.tld -d 2 -probe -mc 200,201,301,302,401,403

# Target list (full URLs, bare subdomains from subfinder/amass, or httpx output) with recursive JS crawl, source maps, and robots/sitemap
urlbinder -l sub.txt -d 2 -sourcemaps -robots -o bound.txt

# Authenticated scan with host-bound session cookie (never leaks to other hosts)
urlbinder -u https://target.tld/app/index.html -d 2 -rl 5 -H "Cookie: session=..."

# Multi-host list with per-host credentials
urlbinder -l targets.txt -H "app.target.tld|Cookie: sid=abc" -H "api.target.tld|Authorization: Bearer tok"

# Pipe from stdin and chain directly into httpx
cat js_urls.txt | urlbinder -silent | httpx -sc -cl

# JSON Lines output filtered to API & config endpoints with live in-scope status probing
urlbinder -u https://target.tld/ -d 2 -sourcemaps -probe -cat api,config -jsonl -o findings.jsonl

# Route traffic through Burp Suite
urlbinder -u https://target.tld/ -d 1 -proxy http://127.0.0.1:8080 -k
```

---

## Flags

| Flag | Default | Description |
|---|---|---|
| `-u` | `""` | Single target URL or bare hostname (JS or HTML; bare hosts default to `https://`) |
| `-l` | `""` | File with one URL, bare subdomain/hostname, or `httpx`-annotated line per line (`-` for stdin) |
| `-f` | `""` | Parse a local JS/HTML/`.map`/`robots.txt`/`sitemap.xml` file offline (`-` for stdin) |
| `-src` | `""` | Original source URL for binding paths extracted from `-f` |
| `-o` | `""` | Save output to file (`0600` permissions); also derives `<output>.tree.log` automatically |
| `-tree` | auto | Custom path for the discovery tree log file (auto-created on every run; passing bare `-tree` keeps the auto filename without consuming the next flag) |
| `-no-tree` | `false` | Disable automatic discovery tree log file creation |
| `-print-tree` | `false` | Also print the discovery tree directly to stdout |
| `-d` | `0` | Follow discovered in-scope JS N levels deep |
| `-c` | `5` | Concurrent worker count |
| `-rl` | `10` | Max requests per second (`0` = unlimited) |
| `-timeout` | `20s` | Per-request HTTP timeout |
| `-max-size` | `30` | Max response body size in MiB |
| `-base` | `""` | Base URL for non-overlapping relative API paths |
| `-origin` | `""` | App origin URL for binding root-relative API/app routes when scanning CDN-hosted JS (keeps static chunks on the CDN host) |
| `-H` | — | Custom header `'Name: value'` or host-bound `'host.tld\|Name: value'` (repeatable) |
| `-header-host` | `""` | Bind plain `-H` headers to these comma-separated hosts |
| `-allow-global-headers` | `false` | Explicitly allow sending sensitive `-H` headers to multiple hosts |
| `-scope` | `""` | Additional in-scope hosts (comma-separated) |
| `--inscope` | `""` | Strict hostname keyword scope filter: only scan/fetch/crawl/probe/redirect hosts containing at least one comma-separated word (e.g. `--inscope groww` or `--inscope groww,assets`; repeatable) |
| `-subs` | `false` | Include subdomains of target hosts in scope |
| `-follow-oos` | `false` | Allow out-of-scope redirects (unauthorized headers still stripped) |
| `-no-redirects` | `false` | Skip HTTP `3xx` redirects without following them (strict HTTP 200 only) |
| `-no-dedup` | `false` | Disable automatic SHA-256 duplicate response body & redirect-target deduplication |
| `-sourcemaps` | `false` | Fetch and parse discovered in-scope `.map` source maps |
| `-robots` | `false` | Fetch `robots.txt` and `sitemap.xml` for in-scope origins |
| `-probe` | `false` | Probe discovered in-scope URLs for HTTP status, length, and content type (skips templated `{slug}`/`[id]`/`:param` routes) |
| `-mc` | `""` | Match comma-separated HTTP status codes when probing (implies `-probe`, e.g. `200,201,301,302,401,403`) |
| `-silent` | `false` | Print only bound URLs (clean for piping) |
| `-jsonl` | `false` | Output JSON Lines with source file, raw path, category, and metadata |
| `-tags` | `false` | Show `[category]` tags next to bound URLs |
| `-cat` | `""` | Filter by comma-separated categories (`api,js,sourcemap,config,asset,document,url,other`) |
| `-in-scope` | `false` | Emit only in-scope bound URLs |
| `-proxy` | `""` | HTTP/SOCKS proxy URL (e.g. `http://127.0.0.1:8080`) |
| `-ua` | Chrome desktop UA | Custom `User-Agent` header (defaults to standard browser UA) |
| `-k` | `false` | Skip TLS certificate verification |
| `-v` | `false` | Verbose diagnostics on stderr |
| `-version` | `false` | Print version and exit |

---

## Discovery Tree Log

Every `urlbinder` run (`-u`, `-l`, `stdin`, or offline `-f`) automatically writes a structured `.tree.log` file (named `<output>.tree.log` when `-o` is set, or `urlbinder_<host>_<timestamp>.tree.log` otherwise; override with `-tree <path>`, print to terminal with `-print-tree`, or disable with `-no-tree`):

```text
urlbinder v2.6.0 — Discovery Tree Log
Generated : 2026-12-29T20:55:00+05:30
Input     : -u https://target.tld/index.html
Scope     : target.tld
Depth     : max=2 | reached=2
Summary   : 12 bound URLs | 6 nodes scanned
============================================================================

[depth 0] https://target.tld/index.html (<base href="https://target.tld/app/">) (1 paths)
└── [depth 1] assets/index.js -> https://target.tld/app/assets/index.js (7 paths)
    ├── [depth 2] ./chunk.js -> https://target.tld/app/assets/chunk.js (1 paths)
    │   └── [api      ] /api/v2/admin/export -> https://target.tld/api/v2/admin/export  [200]
    ├── [depth 1 | sourcemap] index.js.map -> https://target.tld/app/assets/index.js.map (2 paths)
    │   └── [api      ] /internal/metrics -> https://target.tld/internal/metrics
    ├── [api      ] /api/v1/trips -> https://target.tld/api/v1/trips  [200]
    ├── [api      ] api/v1/users -> https://target.tld/api/v1/users  [200]
    └── [url      ] https://partner.tld/external-api  [OOS]
```

---

## Handling HTTP 403 / WAF-Protected Targets

`urlbinder` sends standard browser headers (`User-Agent`, `Accept`, `Accept-Language`, and same-origin `Referer` for static JS/CSS/map assets) by default. If a target uses strict bot protection (e.g. Akamai Bot Manager or Cloudflare TLS fingerprinting) or requires an active browser session:

1. Pass your authorized browser cookies / headers:
   ```bash
   urlbinder -u https://target.tld/app/assets/index.js -H "Cookie: ..." -H "Referer: https://target.tld/app/"
   ```
2. Route through Burp Suite:
   ```bash
   urlbinder -u https://target.tld/app/assets/index.js -proxy http://127.0.0.1:8080 -k
   ```
3. Or save the JS/HTML response from your browser or Burp and run **offline** (zero network requests):
   ```bash
   urlbinder -f index.js -src https://target.tld/app/assets/index.js -o collection.txt
   ```

---

## Development & Testing

```bash
go vet ./...
go test -v -race ./...
```

Sample test fixtures for Vite, Webpack, and HTML (`<base href>`) live under `testdata/`.

---

## Disclaimer

This tool is provided for authorized security testing, bug bounty research, and defensive auditing only. The author is not responsible for misuse or damage caused by unauthorized testing.

## License

MIT — see [LICENSE](LICENSE).
