# 🛡 CyberAudit

🇬🇧 **English** | [🇵🇱 Polski](README.pl.md)

A real, **zero-dependency** website quality and security scanner written in modern Node.js (≥ 20).  
Includes a bilingual (**EN / PL**) web dashboard, a CLI for terminal and CI/CD pipelines, and a JSON REST API.  
Live instance: **https://cyber.nethat.pl**

> **Important:** Because browsers cannot inspect another site's TLS certificates, raw HTTP headers, cookies, or DNS records (CORS / sandbox restrictions), CyberAudit runs a small Node.js backend. **GitHub Pages cannot host the scanner itself** — run it locally, in Docker, or on any Node.js server.

## Features

- **48 real checks** across 4 weighted categories: Security, Domain & E-mail (DNS), Performance, and SEO & Quality.
- **Full EN / PL localization** shared between the browser dashboard, CLI, API, and documentation — switch language without re-scanning.
- **Zero runtime dependencies** — pure Node.js built-ins (`http`, `https`, `tls`, `dns`, `zlib`). No `npm install` required.
- **Hardened by default**: SSRF protection (blocks private/loopback/link-local/IPv4-mapped IPv6 targets on DNS lookup, IP literals, and every redirect hop), strict CSP with zero inline JS, no `innerHTML`, per-IP rate limiting, concurrency cap, and localhost binding by default.
- **Reports & exports**: interactive dashboard with score gauge, filters, JSON export, CSV export (Excel-friendly UTF-8 BOM + `;`), printable PDF view, and local scan history.
- **Deep-dive links**: quick links to SSL Labs, Mozilla Observatory, securityheaders.com, Sucuri, VirusTotal, urlscan.io, PageSpeed Insights, and W3C Validator for the scanned domain.
- **CI-ready CLI**: exit code `1` when overall score drops below `--fail-under N`.

## Quick start

Requires **Node.js ≥ 20** (no `npm install` needed):

```bash
git clone https://github.com/<your-username>/cyberaudit
cd cyberaudit
npm start
```

Open **http://localhost:3000** in your browser.

## CLI usage

```bash
# Basic English report
node bin/cyberaudit.js https://example.com

# Polish report
node bin/cyberaudit.js https://example.com --lang pl

# Export JSON and fail CI if score < 70
node bin/cyberaudit.js https://example.com --output report.json --fail-under 70

# Raw JSON to stdout, skip sensitive-file probes
node bin/cyberaudit.js https://example.com --json --no-probes

# Scan a local dev server
node bin/cyberaudit.js http://127.0.0.1:8080 --allow-private
```

Exit codes: `0` success, `1` score below `--fail-under`, `2` error (invalid URL, blocked target, DNS/network failure, timeout).

### GitHub Actions CI example

```yaml
- name: Audit deployed site
  run: node bin/cyberaudit.js https://example.com --fail-under 70
```

## REST API

- `GET /api/health` → `{ "ok": true, "version": "1.0.0" }`
- `GET /api/scan?url=<target>&lang=<en|pl>&probes=<0|1>`
- `POST /api/scan` with JSON body `{ "url": "https://example.com", "lang": "en", "probes": true }`

Example response (abbreviated):

```json
{
  "tool": { "name": "CyberAudit", "version": "1.0.0" },
  "target": "https://example.com/",
  "finalUrl": "https://example.com/",
  "scannedAt": "2026-12-30T09:00:00.000Z",
  "durationMs": 412,
  "meta": {
    "status": 200,
    "ip": "93.184.216.34",
    "server": "ECS",
    "redirectChain": [],
    "tls": { "protocol": "TLSv1.3", "alpn": "h2", "issuer": "DigiCert", "validTo": "2027-03-01", "daysLeft": 61 }
  },
  "score": {
    "overall": 78,
    "grade": "B",
    "categories": {
      "security": { "score": 68, "pass": 12, "warn": 5, "fail": 3, "info": 1 },
      "dns": { "score": 75, "pass": 2, "warn": 1, "fail": 0, "info": 1 },
      "performance": { "score": 92, "pass": 6, "warn": 1, "fail": 0, "info": 0 },
      "seo": { "score": 88, "pass": 14, "warn": 2, "fail": 0, "info": 0 }
    },
    "counts": { "pass": 34, "warn": 9, "fail": 3, "info": 2, "error": 0 }
  },
  "findings": [
    {
      "id": "hsts",
      "category": "security",
      "weight": 6,
      "severity": "high",
      "status": "fail",
      "title": "HTTP Strict Transport Security (HSTS)",
      "message": "Strict-Transport-Security header is missing.",
      "recommendation": "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    }
  ]
}
```

## Checks performed (48)

| ID | Category | What it checks |
|---|---|---|
| `https` | Security | Final page is served over HTTPS (critical) |
| `http_redirect` | Security | Port 80 redirects to HTTPS with 301/302/307/308 |
| `tls_cert_valid` | Security | Certificate chain & hostname validation (critical) |
| `tls_cert_expiry` | Security | Days until certificate expiration (<30 warn, <14 fail) |
| `tls_protocol` | Security | Negotiated TLS 1.2 or TLS 1.3 |
| `tls_legacy` | Security | Rejects deprecated TLS 1.0 / 1.1 connections |
| `hsts` | Security | `Strict-Transport-Security` header & `max-age` |
| `csp` | Security | `Content-Security-Policy` presence, report-only, unsafe script rules |
| `clickjacking` | Security | `X-Frame-Options` or CSP `frame-ancestors` |
| `x_content_type_options` | Security | `X-Content-Type-Options: nosniff` |
| `referrer_policy` | Security | Safe `Referrer-Policy` header |
| `permissions_policy` | Security | `Permissions-Policy` header presence |
| `coop` | Security | `Cross-Origin-Opener-Policy` header presence |
| `server_disclosure` | Security | Version leakage in `Server`, `X-Powered-By`, etc. |
| `cookies` | Security | `Secure`, `HttpOnly`, and `SameSite` flags on `Set-Cookie` |
| `cors` | Security | Reflects arbitrary `Origin` / wildcard with credentials |
| `mixed_content` | Security | Active and passive `http://` resources inside HTTPS pages |
| `sri` | Security | `integrity` attribute on cross-origin scripts/styles |
| `vulnerable_libs` | Security | Known vulnerable versions (jQuery, Bootstrap, AngularJS, Lodash, Moment) |
| `sensitive_files` | Security | Signature-verified probes (`/.git/HEAD`, `/.env`, `/.htpasswd`, `/phpinfo.php`, `/wp-config.php.bak`, `/server-status`, `/.DS_Store`) (critical) |
| `security_txt` | Security | `/.well-known/security.txt` containing `Contact:` |
| `dns_spf` | DNS | Apex TXT `v=spf1` record (flags `+all`) |
| `dns_dmarc` | DNS | `_dmarc` TXT `v=DMARC1` record & policy |
| `dns_caa` | DNS | DNS CAA certificate issuer restriction |
| `ipv6` | DNS | IPv6 `AAAA` record presence (info only) |
| `response_time` | Performance | TTFB (<600 ms pass, <1500 ms warn) |
| `page_size` | Performance | Decompressed HTML size (<500 KB pass, <2 MB warn) |
| `compression` | Performance | Brotli, gzip, or deflate response compression |
| `http2` | Performance | HTTP/2 negotiated via TLS ALPN |
| `caching` | Performance | `Cache-Control`, `ETag`, or `Last-Modified` presence |
| `redirects` | Performance | Redirect chain length (≤ 1 hop pass) |
| `render_blocking` | Performance | Blocking `<script src>` tags in `<head>` |
| `page_status` | SEO & quality | Final HTTP status is 2xx |
| `title` | SEO & quality | `<title>` present and 10–60 characters |
| `meta_description` | SEO & quality | Meta description present and 50–160 characters |
| `viewport` | SEO & quality | Responsive `width=device-width` viewport tag |
| `html_lang` | SEO & quality | `lang` attribute on `<html>` |
| `h1` | SEO & quality | Exactly one `<h1>` heading |
| `img_alt` | SEO & quality | `<img>` elements include `alt` attribute |
| `canonical` | SEO & quality | `<link rel="canonical">` present |
| `robots_txt` | SEO & quality | Accessible plain-text `/robots.txt` |
| `sitemap` | SEO & quality | `Sitemap:` in robots.txt or valid `/sitemap.xml` |
| `noindex` | SEO & quality | Detects `noindex` in meta robots or `X-Robots-Tag` |
| `open_graph` | SEO & quality | `og:title` and `og:image` meta tags |
| `favicon` | SEO & quality | Favicon `<link>` tag or `/favicon.ico` |
| `charset` | SEO & quality | Charset declared in header or `<meta charset>` |
| `doctype` | SEO & quality | Document starts with `<!DOCTYPE html>` |
| `structured_data` | SEO & quality | JSON-LD structured data presence (info only) |

## Scoring & grades

Each category score is a weighted average (`pass = 1`, `warn = 0.5`, `fail = 0`; `info`/`error` and weight `0` checks are excluded).  
Overall score uses renormalized category weights:

- **Security:** 45%
- **SEO & quality:** 25%
- **Performance:** 20%
- **Domain & e-mail (DNS):** 10%

If any **critical** check fails (`https`, `tls_cert_valid`, or `sensitive_files`), the overall score is capped at **49**.

Grades: **A+** ≥ 95 · **A** ≥ 85 · **B** ≥ 75 · **C** ≥ 65 · **D** ≥ 50 · **F** < 50

## Docker

```bash
docker build -t cyberaudit .
docker run -p 3000:3000 cyberaudit
```

## Deployment on your own server (tunnel)

To host CyberAudit publicly (e.g. at **https://cyber.nethat.pl**) behind Cloudflare Tunnel or another reverse proxy:

1. **Clone and create a dedicated user:**
   ```bash
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin cyberaudit
   sudo git clone https://github.com/<your-username>/cyberaudit /opt/cyberaudit
   sudo chown -R cyberaudit:cyberaudit /opt/cyberaudit
   ```
2. **Start with systemd** (or Docker Compose):
   - **systemd:** copy [deploy/cyberaudit.service](deploy/cyberaudit.service) to `/etc/systemd/system/`, adjust `ExecStart` if `which node` differs, then run:
     ```bash
     sudo systemctl daemon-reload
     sudo systemctl enable --now cyberaudit
     ```
   - **Docker Compose:** from `/opt/cyberaudit`, run `docker compose up -d` (uses [docker-compose.yml](docker-compose.yml), binds only `127.0.0.1:3000`).
3. **Configure Cloudflare Tunnel** using [deploy/cloudflared-config.yml](deploy/cloudflared-config.yml):
   ```bash
   cloudflared tunnel login
   cloudflared tunnel create cyberaudit
   cloudflared tunnel route dns cyberaudit cyber.nethat.pl
   # Copy deploy/cloudflared-config.yml to /etc/cloudflared/config.yml and set <TUNNEL_ID>
   cloudflared service install
   ```
4. **Verify:**
   ```bash
   curl https://cyber.nethat.pl/api/health
   ```

> **Security warnings:**
> - Keep `HOST=127.0.0.1` (or host binding `127.0.0.1:3000:3000` in Docker Compose) so only the tunnel can reach the Node.js process.
> - Set `TRUST_PROXY=1` **only** behind a trusted tunnel/reverse proxy — otherwise clients can spoof forwarding headers to bypass rate limiting.
> - **Never** set `ALLOW_PRIVATE=1` on a public deployment.
> - Consider adding a Cloudflare WAF rate-limiting rule on `/api/scan` for an extra layer of protection.

## Configuration

| Environment variable | Default | Description |
|---|---|---|
| `PORT` | `3000` | Port to listen on |
| `HOST` | `127.0.0.1` | Bind address (Docker sets `0.0.0.0`) |
| `TRUST_PROXY` | unset | Set to `1` behind a tunnel/proxy to read `CF-Connecting-IP` / `X-Forwarded-For` / `X-Real-IP` |
| `PUBLIC_HSTS` | unset | Set to `1` to send `Strict-Transport-Security: max-age=31536000; includeSubDomains` |
| `RATE_LIMIT_MAX` | `20` | Max `/api/scan` requests per IP per window |
| `RATE_LIMIT_WINDOW_MIN` | `10` | Rate-limit window length in minutes |
| `MAX_CONCURRENT` | `3` | Max concurrent scans running at once |
| `ALLOW_PRIVATE` | unset | Set to `1` to allow scanning localhost/private IPs (**local use only**) |

## Security & ethics

- Scan **only** websites you own or have explicit permission to test.
- File-exposure probes are light, non-intrusive `GET` requests with content-signature checks (resistant to soft-404s) and can be disabled with `--no-probes` or the dashboard checkbox.
- Built-in SSRF protection blocks private, loopback, link-local, multicast, reserved, and IPv4-mapped IPv6 targets at every step (initial lookup, IP literals, redirect hops, and TLS connections).
- The web server binds to `127.0.0.1` by default and applies strict security headers to all responses.

## Limitations

- HTML parsing uses lightweight regular expressions rather than a full DOM parser.
- Does not execute client-side JavaScript (no headless browser rendering).
- Automated passive checks are not a replacement for a full penetration test.
- Cannot be hosted as a static site on GitHub Pages (requires a Node.js backend).

## Tests

```bash
npm test
```

## License

[MIT](LICENSE)
