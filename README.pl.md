# 🛡 CyberAudit

[🇬🇧 English](README.md) | 🇵🇱 **Polski**

Prawdziwy, **bezzależnościowy** skaner jakości i bezpieczeństwa stron WWW napisany w nowoczesnym Node.js (≥ 20).  
Zawiera dwujęzyczny panel webowy (**EN / PL**), narzędzie CLI do terminala i CI/CD oraz REST API w formacie JSON.  
Instancja online: **https://cyber.nethat.pl**

> **Ważne:** Przeglądarka nie może samodzielnie odczytywać certyfikatów TLS, surowych nagłówków HTTP, ciasteczek ani rekordów DNS obcej domeny (ograniczenia CORS / sandbox), dlatego CyberAudit wymaga lekkiego backendu Node.js. **GitHub Pages nie uruchomi samego skanera** — działa lokalnie, w Dockerze lub na dowolnym serwerze Node.js.

## Możliwości

- **48 realnych testów** w 4 ważonych kategoriach: Bezpieczeństwo, Domena i e-mail (DNS), Wydajność oraz SEO i jakość.
- **Pełne tłumaczenie EN / PL** współdzielone między panelem webowym, CLI, API i dokumentacją — zmiana języka nie wymaga ponownego skanowania.
- **Zero zależności zewnętrznych** — wyłącznie wbudowane moduły Node.js (`http`, `https`, `tls`, `dns`, `zlib`). Nie trzeba uruchamiać `npm install`.
- **Bezpieczny domyślnie**: ochrona SSRF (blokuje prywatne, lokalne, link-local i zmapowane IPv6 przy rozwiązywaniu DNS, literałach IP oraz na każdym przekierowaniu), restrykcyjne CSP bez inline JS, brak `innerHTML`, limit zapytań na IP, limit równoległych skanów oraz domyślny nasłuch na `127.0.0.1`.
- **Raporty i eksport**: interaktywny panel z zegarem wyniku, filtrami, eksportem JSON, eksportem CSV (UTF-8 BOM + `;` pod Excela), drukiem do PDF oraz lokalną historią skanów.
- **Pogłębiona analiza**: linki do SSL Labs, Mozilla Observatory, securityheaders.com, Sucuri, VirusTotal, urlscan.io, PageSpeed Insights oraz W3C Validator dla skanowanej domeny.
- **Gotowy do CI**: kod wyjścia `1`, gdy wynik ogólny spadnie poniżej `--fail-under N`.

## Szybki start

Wymaga **Node.js ≥ 20** (bez `npm install`):

```bash
git clone https://github.com/<your-username>/cyberaudit
cd cyberaudit
npm start
```

Otwórz **http://localhost:3000** w przeglądarce.

## Użycie CLI

```bash
# Raport po angielsku
node bin/cyberaudit.js https://example.com

# Raport po polsku
node bin/cyberaudit.js https://example.com --lang pl

# Zapisz JSON i przerwij CI, jeśli wynik < 70
node bin/cyberaudit.js https://example.com --output raport.json --fail-under 70

# Surowy JSON na stdout, pomiń sondy wrażliwych plików
node bin/cyberaudit.js https://example.com --json --no-probes

# Skan lokalnego serwera deweloperskiego
node bin/cyberaudit.js http://127.0.0.1:8080 --allow-private
```

Kody wyjścia: `0` sukces, `1` wynik poniżej `--fail-under`, `2` błąd (nieprawidłowy URL, zablokowany cel, błąd DNS/sieci, timeout).

### Przykład w GitHub Actions CI

```yaml
- name: Audyt wdrożonej strony
  run: node bin/cyberaudit.js https://example.com --fail-under 70 --lang pl
```

## REST API

- `GET /api/health` → `{ "ok": true, "version": "1.0.0" }`
- `GET /api/scan?url=<cel>&lang=<en|pl>&probes=<0|1>`
- `POST /api/scan` z ciałem JSON `{ "url": "https://example.com", "lang": "pl", "probes": true }`

Przykładowa odpowiedź (skrócona):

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
      "message": "Brak nagłówka Strict-Transport-Security.",
      "recommendation": "Dodaj nagłówek: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    }
  ]
}
```

## Lista testów (48)

| ID | Kategoria | Co sprawdza |
|---|---|---|
| `https` | Bezpieczeństwo | Strona końcowa jest serwowana przez HTTPS (krytyczny) |
| `http_redirect` | Bezpieczeństwo | Port 80 przekierowuje na HTTPS kodem 301/302/307/308 |
| `tls_cert_valid` | Bezpieczeństwo | Poprawność łańcucha i nazwy hosta w certyfikacie (krytyczny) |
| `tls_cert_expiry` | Bezpieczeństwo | Dni do wygaśnięcia certyfikatu (<30 uwaga, <14 błąd) |
| `tls_protocol` | Bezpieczeństwo | Wynegocjowana wersja TLS 1.2 lub TLS 1.3 |
| `tls_legacy` | Bezpieczeństwo | Odrzucanie przestarzałych TLS 1.0 / 1.1 |
| `hsts` | Bezpieczeństwo | Nagłówek `Strict-Transport-Security` i `max-age` |
| `csp` | Bezpieczeństwo | Obecność `Content-Security-Policy`, tryb report-only, niebezpieczne dyrektywy |
| `clickjacking` | Bezpieczeństwo | `X-Frame-Options` lub CSP `frame-ancestors` |
| `x_content_type_options` | Bezpieczeństwo | `X-Content-Type-Options: nosniff` |
| `referrer_policy` | Bezpieczeństwo | Bezpieczna wartość `Referrer-Policy` |
| `permissions_policy` | Bezpieczeństwo | Obecność `Permissions-Policy` |
| `coop` | Bezpieczeństwo | Obecność `Cross-Origin-Opener-Policy` |
| `server_disclosure` | Bezpieczeństwo | Ujawnianie wersji w `Server`, `X-Powered-By` itp. |
| `cookies` | Bezpieczeństwo | Flagi `Secure`, `HttpOnly` i `SameSite` na `Set-Cookie` |
| `cors` | Bezpieczeństwo | Odbijanie dowolnego `Origin` / `*` z poświadczeniami |
| `mixed_content` | Bezpieczeństwo | Aktywne i pasywne zasoby `http://` na stronie HTTPS |
| `sri` | Bezpieczeństwo | Atrybut `integrity` na zewnętrznych skryptach/stylach |
| `vulnerable_libs` | Bezpieczeństwo | Znane podatne wersje (jQuery, Bootstrap, AngularJS, Lodash, Moment) |
| `sensitive_files` | Bezpieczeństwo | Sondy z weryfikacją sygnatury treści (`/.git/HEAD`, `/.env`, `/.htpasswd`, `/phpinfo.php`, `/wp-config.php.bak`, `/server-status`, `/.DS_Store`) (krytyczny) |
| `security_txt` | Bezpieczeństwo | `/.well-known/security.txt` z polem `Contact:` |
| `dns_spf` | DNS | Rekord TXT `v=spf1` (wykrywa `+all`) |
| `dns_dmarc` | DNS | Rekord TXT `_dmarc` `v=DMARC1` i polityka |
| `dns_caa` | DNS | Rekord DNS CAA ograniczający wystawców certyfikatów |
| `ipv6` | DNS | Obecność rekordu IPv6 `AAAA` (informacyjny) |
| `response_time` | Wydajność | TTFB (<600 ms OK, <1500 ms uwaga) |
| `page_size` | Wydajność | Rozmiar HTML po dekompresji (<500 KB OK, <2 MB uwaga) |
| `compression` | Wydajność | Kompresja Brotli, gzip lub deflate |
| `http2` | Wydajność | HTTP/2 wynegocjowany przez TLS ALPN |
| `caching` | Wydajność | Obecność `Cache-Control`, `ETag` lub `Last-Modified` |
| `redirects` | Wydajność | Długość łańcucha przekierowań (≤ 1 skok OK) |
| `render_blocking` | Wydajność | Blokujące tagi `<script src>` w `<head>` |
| `page_status` | SEO i jakość | Końcowy status HTTP to 2xx |
| `title` | SEO i jakość | `<title>` obecny i długość 10–60 znaków |
| `meta_description` | SEO i jakość | Meta description obecny i długość 50–160 znaków |
| `viewport` | SEO i jakość | Responsywny tag viewport `width=device-width` |
| `html_lang` | SEO i jakość | Atrybut `lang` na `<html>` |
| `h1` | SEO i jakość | Dokładnie jeden nagłówek `<h1>` |
| `img_alt` | SEO i jakość | Obrazki `<img>` posiadają atrybut `alt` |
| `canonical` | SEO i jakość | Obecny link `<link rel="canonical">` |
| `robots_txt` | SEO i jakość | Dostępny tekstowy plik `/robots.txt` |
| `sitemap` | SEO i jakość | `Sitemap:` w robots.txt lub poprawny `/sitemap.xml` |
| `noindex` | SEO i jakość | Wykrywa `noindex` w meta robots lub `X-Robots-Tag` |
| `open_graph` | SEO i jakość | Tagi `og:title` i `og:image` |
| `favicon` | SEO i jakość | Link do favicon lub plik `/favicon.ico` |
| `charset` | SEO i jakość | Kodowanie znaków w nagłówku lub `<meta charset>` |
| `doctype` | SEO i jakość | Dokument zaczyna się od `<!DOCTYPE html>` |
| `structured_data` | SEO i jakość | Dane strukturalne JSON-LD (informacyjny) |

## Punktacja i oceny

Wynik każdej kategorii to średnia ważona (`pass = 1`, `warn = 0.5`, `fail = 0`; testy `info`/`error` oraz o wadze `0` nie wpływają na wynik).  
Wynik ogólny korzysta z renormalizowanych wag kategorii:

- **Bezpieczeństwo:** 45%
- **SEO i jakość:** 25%
- **Wydajność:** 20%
- **Domena i e-mail (DNS):** 10%

Jeśli dowolny test **krytyczny** zakończy się błędem (`https`, `tls_cert_valid` lub `sensitive_files`), wynik ogólny jest ograniczony do maksymalnie **49**.

Oceny: **A+** ≥ 95 · **A** ≥ 85 · **B** ≥ 75 · **C** ≥ 65 · **D** ≥ 50 · **F** < 50

## Docker

```bash
docker build -t cyberaudit .
docker run -p 3000:3000 cyberaudit
```

## Wdrożenie na własnym serwerze (tunel)

Aby udostępnić CyberAudit publicznie (np. pod adresem **https://cyber.nethat.pl**) przez Cloudflare Tunnel lub inne reverse proxy:

1. **Sklonuj repozytorium i utwórz osobnego użytkownika:**
   ```bash
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin cyberaudit
   sudo git clone https://github.com/<your-username>/cyberaudit /opt/cyberaudit
   sudo chown -R cyberaudit:cyberaudit /opt/cyberaudit
   ```
2. **Uruchom przez systemd** (lub Docker Compose):
   - **systemd:** skopiuj [deploy/cyberaudit.service](deploy/cyberaudit.service) do `/etc/systemd/system/`, popraw `ExecStart` jeśli `which node` zwraca inną ścieżkę, a potem:
     ```bash
     sudo systemctl daemon-reload
     sudo systemctl enable --now cyberaudit
     ```
   - **Docker Compose:** w katalogu `/opt/cyberaudit` uruchom `docker compose up -d` (korzysta z [docker-compose.yml](docker-compose.yml), wystawia port wyłącznie na `127.0.0.1:3000`).
3. **Skonfiguruj Cloudflare Tunnel** na bazie [deploy/cloudflared-config.yml](deploy/cloudflared-config.yml):
   ```bash
   cloudflared tunnel login
   cloudflared tunnel create cyberaudit
   cloudflared tunnel route dns cyberaudit cyber.nethat.pl
   # Skopiuj deploy/cloudflared-config.yml do /etc/cloudflared/config.yml i podmień <TUNNEL_ID>
   cloudflared service install
   ```
4. **Sprawdź działanie:**
   ```bash
   curl https://cyber.nethat.pl/api/health
   ```

> **Ostrzeżenia bezpieczeństwa:**
> - Zachowaj `HOST=127.0.0.1` (lub bindowanie `127.0.0.1:3000:3000` w Docker Compose), aby wyłącznie tunel miał dostęp do procesu Node.js.
> - Ustaw `TRUST_PROXY=1` **wyłącznie** za zaufanym tunelem lub reverse proxy — w przeciwnym razie nagłówki IP można podrobić i ominąć rate limit.
> - **Nigdy** nie ustawiaj `ALLOW_PRIVATE=1` na publicznym wdrożeniu.
> - Warto dodatkowo włączyć regułę rate limitingu w Cloudflare WAF dla ścieżki `/api/scan`.

## Konfiguracja

| Zmienna środowiskowa | Domyślnie | Opis |
|---|---|---|
| `PORT` | `3000` | Port nasłuchu serwera |
| `HOST` | `127.0.0.1` | Adres bindowania (Docker ustawia `0.0.0.0`) |
| `TRUST_PROXY` | brak | Ustaw `1` za tunelem/proxy, aby czytać `CF-Connecting-IP` / `X-Forwarded-For` / `X-Real-IP` |
| `PUBLIC_HSTS` | brak | Ustaw `1`, aby wysyłać `Strict-Transport-Security: max-age=31536000; includeSubDomains` |
| `RATE_LIMIT_MAX` | `20` | Maks. liczba żądań `/api/scan` na IP w oknie czasowym |
| `RATE_LIMIT_WINDOW_MIN` | `10` | Długość okna rate limitu w minutach |
| `MAX_CONCURRENT` | `3` | Maks. liczba równoległych skanów |
| `ALLOW_PRIVATE` | brak | Ustaw `1`, aby zezwolić na skanowanie localhost / prywatnych IP (**tylko lokalnie**) |

## Bezpieczeństwo i etyka

- Skanuj **wyłącznie** strony należące do Ciebie lub za wyraźną zgodą właściciela.
- Sondy plików wykonują lekkie, nieinwazyjne zapytania `GET` z weryfikacją sygnatur treści (odporne na soft-404) i można je wyłączyć flagą `--no-probes` lub w panelu.
- Wbudowana ochrona SSRF blokuje prywatne, lokalne, link-local, multicast, zarezerwowane i zmapowane IPv6 na każdym etapie (lookup DNS, literały IP, przekierowania i połączenia TLS).
- Serwer domyślnie nasłuchuje wyłącznie na `127.0.0.1` i wysyła restrykcyjne nagłówki bezpieczeństwa.

## Ograniczenia

- Parser HTML opiera się na lekkich wyrażeniach regularnych, a nie pełnym silniku DOM.
- Skaner nie uruchamia JavaScriptu po stronie klienta (brak headless browsera).
- Automatyczne testy pasywne nie zastępują pełnego testu penetracyjnego.
- Nie można uruchomić skanera jako strony statycznej na GitHub Pages (wymaga backendu Node.js).

## Testy

```bash
npm test
```

## Licencja

[MIT](LICENSE)
