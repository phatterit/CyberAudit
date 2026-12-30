import http from 'node:http';
import zlib from 'node:zlib';

const BAD_HTML = `<!DOCTYPE html>
<html>
<head></head>
<body>
  <img src="/logo.png">
  <script src="/js/jquery-1.12.4.min.js"></script>
  <h1>One</h1>
  <h1>Two</h1>
</body>
</html>`;

const GOOD_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>CyberAudit Example Fixture Page</title>
  <meta name="description" content="This is a well-formed HTML5 test fixture page used by CyberAudit automated integration tests.">
  <meta property="og:title" content="CyberAudit Fixture">
  <meta property="og:image" content="/og.png">
  <link rel="canonical" href="http://127.0.0.1/">
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
</head>
<body>
  <h1>Welcome to CyberAudit</h1>
  <img src="/hero.png" alt="CyberAudit hero banner">
</body>
</html>`;

export function startFixture(kind) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const urlPath = (req.url || '/').split('?')[0];

      if (kind === 'bad') {
        if (urlPath === '/.git/HEAD') {
          res.writeHead(200, { 'Content-Type': 'text/plain' });
          res.end('ref: refs/heads/main\n');
          return;
        }
        // Soft-404 trap: every other path (including /.env) returns 200 HTML.
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'X-Powered-By': 'PHP/7.2.1',
          'Set-Cookie': 'sid=1',
        });
        res.end(BAD_HTML);
        return;
      }

      // Good fixture
      const commonHeaders = {
        'Content-Security-Policy':
          "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'",
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
        'Cross-Origin-Opener-Policy': 'same-origin',
        'Cache-Control': 'public, max-age=300',
      };

      if (urlPath === '/robots.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('User-agent: *\nAllow: /\nSitemap: http://127.0.0.1/sitemap.xml\n');
        return;
      }
      if (urlPath === '/sitemap.xml') {
        res.writeHead(200, { 'Content-Type': 'application/xml; charset=utf-8' });
        res.end('<?xml version="1.0"?><urlset><url><loc>http://127.0.0.1/</loc></url></urlset>');
        return;
      }
      if (urlPath === '/.well-known/security.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Contact: mailto:security@example.com\nExpires: 2027-12-31T00:00:00.000Z\n');
        return;
      }
      if (urlPath === '/') {
        const gzipped = zlib.gzipSync(Buffer.from(GOOD_HTML, 'utf8'));
        res.writeHead(200, {
          ...commonHeaders,
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Encoding': 'gzip',
          'Set-Cookie': 'session=abc; HttpOnly; SameSite=Lax',
        });
        res.end(gzipped);
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not Found');
    });

    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        port: addr.port,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}
