import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { scan } from '../src/scanner.js';
import { createServer } from '../server.js';
import { startFixture } from './helpers/fixture-server.js';

function mapFindings(report) {
  return Object.fromEntries(report.findings.map((f) => [f.id, f]));
}

test('integration scan on bad and good fixtures', async () => {
  const bad = await startFixture('bad');
  const good = await startFixture('good');
  try {
    const badReport = await scan(bad.url, { allowPrivate: true });
    const badMap = mapFindings(badReport);

    assert.equal(badMap.sensitive_files.status, 'fail');
    assert.match(badMap.sensitive_files.evidence, /\/\.git\/HEAD/);
    assert.doesNotMatch(badMap.sensitive_files.evidence, /\/\.env/);
    assert.equal(badMap.csp.status, 'fail');
    assert.equal(badMap.server_disclosure.status, 'warn');
    assert.equal(badMap.vulnerable_libs.status, 'warn');
    assert.equal(badMap.cookies.status, 'warn');
    assert.equal(badMap.title.status, 'fail');
    assert.equal(badMap.https.status, 'fail');
    assert.equal(badMap.tls_cert_valid.status, 'info');
    assert.equal(badMap.tls_cert_expiry.status, 'info');
    assert.equal(badMap.tls_protocol.status, 'info');
    assert.equal(badMap.tls_legacy.status, 'info');
    assert.equal(badMap.dns_spf.status, 'info');
    assert.equal(badMap.dns_dmarc.status, 'info');
    assert.equal(badMap.dns_caa.status, 'info');

    const goodReport = await scan(good.url, { allowPrivate: true });
    const goodMap = mapFindings(goodReport);

    assert.equal(goodMap.csp.status, 'pass');
    assert.equal(goodMap.compression.status, 'pass');
    assert.equal(goodMap.sitemap.status, 'pass');
    assert.equal(goodMap.security_txt.status, 'pass');
    assert.ok(
      goodReport.score.categories.seo.score > badReport.score.categories.seo.score,
      `Expected good SEO (${goodReport.score.categories.seo.score}) > bad SEO (${badReport.score.categories.seo.score})`
    );
  } finally {
    await bad.close();
    await good.close();
  }
});

test('handles cookie-gated redirects, meta charset decoding, and blocks HTML soft-404 on security.txt & favicon', async () => {
  // Encode "Żółć — Strona główna" in ISO-8859-2 bytes:
  // Ż=0xAF, ó=0xF3, ł=0xB3, ć=0xE6
  const isoTitleBytes = Buffer.from([
    0xaf, 0xf3, 0xb3, 0xe6, 0x20, 0x2d, 0x20,
    ...Buffer.from('Strona testowa firmy', 'ascii'),
  ]);
  const htmlPrefix = Buffer.from(
    '<!DOCTYPE html><html lang="pl"><head><meta charset="iso-8859-2"><meta name="viewport" content="width=device-width, initial-scale=1"><title>',
    'ascii'
  );
  const htmlSuffix = Buffer.from(
    '</title></head><body><h1>Witamy</h1><p>Contact: biuro@example.pl</p></body></html>',
    'ascii'
  );
  const fullIsoHtml = Buffer.concat([htmlPrefix, isoTitleBytes, htmlSuffix]);

  const srv = http.createServer((req, res) => {
    const p = (req.url || '/').split('?')[0];
    if (p === '/') {
      if (!(req.headers.cookie || '').includes('gate=1')) {
        res.writeHead(302, {
          Location: '/?checked=1',
          'Set-Cookie': 'gate=1; Path=/',
        });
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(fullIsoHtml);
      return;
    }
    // Soft-404 returning HTML containing "Contact:" for everything else (including security.txt and favicon.ico)
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(fullIsoHtml);
  });

  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${srv.address().port}/`;

  try {
    const report = await scan(url, { allowPrivate: true });
    const byId = mapFindings(report);

    assert.equal(byId.page_status.status, 'pass');
    assert.equal(byId.title.status, 'pass');
    assert.equal(byId.title.params.title, 'Żółć - Strona testowa firmy');
    // Redirect cookie without HttpOnly/SameSite was captured across the 302 hop
    assert.equal(byId.cookies.status, 'warn');
    // Soft-404 HTML with "Contact:" must NOT pass security_txt or favicon
    assert.equal(byId.security_txt.status, 'warn');
    assert.equal(byId.favicon.status, 'warn');
  } finally {
    await new Promise((r) => srv.close(() => r()));
  }
});

test('CyberAudit server passes compression, caching, CSP and SEO checks when scanning itself', async () => {
  const appServer = createServer({ allowPrivate: true, publicHsts: true });
  await new Promise((r) => appServer.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${appServer.address().port}/`;

  try {
    const report = await scan(url, { allowPrivate: true });
    const byId = mapFindings(report);

    assert.equal(report.score.counts.error, 0);
    assert.equal(byId.compression.status, 'pass');
    assert.equal(byId.caching.status, 'pass');
    assert.equal(byId.csp.status, 'pass');
    assert.equal(byId.clickjacking.status, 'pass');
    assert.equal(byId.robots_txt.status, 'pass');
    assert.equal(byId.sitemap.status, 'pass');
    assert.equal(byId.security_txt.status, 'pass');
    assert.equal(byId.open_graph.status, 'pass');
    assert.equal(byId.canonical.status, 'pass');
  } finally {
    await new Promise((r) => appServer.close(() => r()));
  }
});
