import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createServer } from '../server.js';

function rawGet(port, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method: 'GET', headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

test('server serves static files securely, guards traversal and enforces API validation', async () => {
  const server = createServer({ allowPrivate: false });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;

  try {
    const home = await rawGet(port, '/');
    assert.equal(home.status, 200);
    assert.ok(home.headers['content-security-policy']);
    assert.equal(home.headers['strict-transport-security'], undefined);

    const secTxt = await rawGet(port, '/.well-known/security.txt');
    assert.equal(secTxt.status, 200);
    assert.match(secTxt.body, /Contact:/);

    const robots = await rawGet(port, '/robots.txt');
    assert.equal(robots.status, 200);

    const i18n = await rawGet(port, '/i18n/messages.js');
    assert.equal(i18n.status, 200);
    assert.match(i18n.headers['content-type'], /javascript/);

    const trav1 = await rawGet(port, '/../package.json');
    assert.equal(trav1.status, 404);

    const trav2 = await rawGet(port, '/%2e%2e/package.json');
    assert.equal(trav2.status, 404);

    const missing = await rawGet(port, '/api/scan');
    assert.equal(missing.status, 400);
    assert.equal(JSON.parse(missing.body).error.code, 'INVALID_URL');

    const blocked = await rawGet(port, '/api/scan?url=http://127.0.0.1:80&lang=pl');
    assert.equal(blocked.status, 400);
    const parsedBlocked = JSON.parse(blocked.body);
    assert.equal(parsedBlocked.error.code, 'BLOCKED_TARGET');
    assert.match(parsedBlocked.error.message, /SSRF|prywatnych|lokalnych/i);
  } finally {
    await new Promise((r) => server.close(() => r()));
  }
});

test('trustProxy enables per-client rate limiting via proxy headers', async () => {
  const server = createServer({ trustProxy: true, rateLimitMax: 1 });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;

  try {
    const first = await rawGet(port, '/api/scan', { 'CF-Connecting-IP': '203.0.113.5' });
    assert.equal(first.status, 400);
    assert.equal(JSON.parse(first.body).error.code, 'INVALID_URL');

    const secondSame = await rawGet(port, '/api/scan', { 'CF-Connecting-IP': '203.0.113.5' });
    assert.equal(secondSame.status, 429);

    const otherClient = await rawGet(port, '/api/scan', { 'CF-Connecting-IP': '203.0.113.6' });
    assert.equal(otherClient.status, 400);
    assert.equal(JSON.parse(otherClient.body).error.code, 'INVALID_URL');
  } finally {
    await new Promise((r) => server.close(() => r()));
  }
});

test('rate limiting ignores forwarding headers when trustProxy is false', async () => {
  const server = createServer({ trustProxy: false, rateLimitMax: 1 });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;

  try {
    const first = await rawGet(port, '/api/scan', { 'CF-Connecting-IP': '203.0.113.5' });
    assert.equal(first.status, 400);

    const secondDiff = await rawGet(port, '/api/scan', { 'CF-Connecting-IP': '203.0.113.6' });
    assert.equal(secondDiff.status, 429);
  } finally {
    await new Promise((r) => server.close(() => r()));
  }
});

test('publicHsts sends Strict-Transport-Security header when enabled', async () => {
  const server = createServer({ publicHsts: true });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;

  try {
    const home = await rawGet(port, '/');
    assert.equal(home.status, 200);
    assert.match(home.headers['strict-transport-security'], /max-age=31536000/);
  } finally {
    await new Promise((r) => server.close(() => r()));
  }
});
