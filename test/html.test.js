import test from 'node:test';
import assert from 'node:assert/strict';
import {
  getHeadSection,
  getHtmlLang,
  getMeta,
  getTags,
  getTitle,
  hasDoctype,
  hasJsonLd,
} from '../src/html.js';

test('HTML helpers parse tags, title, meta, lang, doctype and ignore comments', () => {
  const html = `<!DOCTYPE html>
  <html lang="pl">
  <head>
    <!-- <title>Commented out</title> -->
    <title>Test &amp; Audit</title>
    <meta name="description" content="Sample A > B description">
    <meta property="og:title" content="OG Title">
    <script src="/a.js"></script>
    <script src="/b.js" defer></script>
    <script type="application/ld+json">{}</script>
  </head>
  <body>
    <script>
      const fakeTemplate = '<img src="/fake.png"><h1>Fake heading in JS</h1>';
    </script>
    <h1>Real Heading</h1>
    <img src="/1.png" alt="Go -> Home">
    <img src="/2.png">
  </body>
  </html>`;

  assert.equal(hasDoctype(html), true);
  assert.equal(getHtmlLang(html), 'pl');
  assert.equal(getTitle(html), 'Test & Audit');
  assert.equal(getMeta(html, 'description'), 'Sample A > B description');
  assert.equal(getMeta(html, 'og:title'), 'OG Title');
  assert.equal(hasJsonLd(html), true);
  assert.equal(getTags(html, 'h1').length, 1);
  const imgs = getTags(html, 'img');
  assert.equal(imgs.length, 2);
  assert.equal(imgs[0].alt, 'Go -> Home');
  assert.equal(imgs[0].src, '/1.png');
  assert.equal(getTags(getHeadSection(html), 'script').length, 3);
});
