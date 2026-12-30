import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeCsp, checkHeaders, parseHsts } from '../src/checks/headers.js';
import { checkCookies } from '../src/checks/cookies.js';

test('parseHsts extracts max-age, includeSubDomains and preload', () => {
  assert.deepEqual(parseHsts('max-age=31536000; includeSubDomains; preload'), {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true,
  });
  assert.equal(parseHsts('includeSubDomains'), null);
  assert.equal(parseHsts(undefined), null);
});

test('analyzeCsp handles unsafe directives, strict-dynamic, data:/https:, and comma-separated policies', () => {
  const weak = analyzeCsp("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' * data:");
  assert.deepEqual(weak.issues, ["'unsafe-inline'", "'unsafe-eval'", '*', 'data:']);

  const withNonce = analyzeCsp("default-src 'self'; script-src 'nonce-abc123' 'unsafe-inline'; frame-ancestors 'none'");
  assert.deepEqual(withNonce.issues, []);
  assert.equal(withNonce.hasFrameAncestors, true);

  const strictDyn = analyzeCsp(
    "script-src 'nonce-r4nd0m' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'"
  );
  assert.deepEqual(strictDyn.issues, []);

  const multiPolicy = analyzeCsp(
    "default-src https:, default-src 'self'; script-src 'self'; frame-ancestors 'none'"
  );
  assert.deepEqual(multiPolicy.issues, []);
  assert.equal(multiPolicy.hasFrameAncestors, true);
});

test('checkHeaders detects missing headers, duplicate XFO, fallback Referrer-Policy, meta CSP and server disclosure', () => {
  const findings = checkHeaders(
    {
      server: 'nginx/1.18.0',
      'x-powered-by': 'PHP/8.1',
    },
    { isHttps: true }
  );
  const byId = Object.fromEntries(findings.map((f) => [f.id, f]));
  assert.equal(byId.hsts.status, 'fail');
  assert.equal(byId.csp.status, 'fail');
  assert.equal(byId.clickjacking.status, 'fail');
  assert.equal(byId.server_disclosure.status, 'warn');
  assert.match(byId.server_disclosure.evidence, /nginx\/1\.18\.0/);

  const edge = checkHeaders(
    {
      'x-frame-options': 'SAMEORIGIN, SAMEORIGIN',
      'referrer-policy': 'no-referrer, strict-origin-when-cross-origin',
      'x-content-type-options': 'nosniff, nosniff',
    },
    {
      isHttps: false,
      html: '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; frame-ancestors \'none\'">',
    }
  );
  const edgeById = Object.fromEntries(edge.map((f) => [f.id, f]));
  assert.equal(edgeById.csp.status, 'warn');
  assert.equal(edgeById.clickjacking.status, 'pass');
  assert.equal(edgeById.clickjacking.params.value, 'SAMEORIGIN');
  assert.equal(edgeById.referrer_policy.status, 'pass');
  assert.equal(edgeById.x_content_type_options.status, 'pass');
});

test('checkCookies flags missing Secure on HTTPS, SameSite=None without Secure, __Host- violations, and missing HttpOnly/SameSite', () => {
  const failRes = checkCookies({ 'set-cookie': ['sid=1'] }, { isHttps: true });
  assert.equal(failRes.status, 'fail');
  assert.match(failRes.evidence, /Secure/);

  const sameSiteNone = checkCookies(
    { 'set-cookie': ['track=1; HttpOnly; SameSite=None'] },
    { isHttps: false }
  );
  assert.equal(sameSiteNone.status, 'fail');
  assert.match(sameSiteNone.evidence, /SameSite=None/);

  const hostPrefixBad = checkCookies(
    { 'set-cookie': ['__Host-sess=1; Secure; HttpOnly; SameSite=Lax; Domain=example.com; Path=/'] },
    { isHttps: true }
  );
  assert.equal(hostPrefixBad.status, 'fail');
  assert.match(hostPrefixBad.evidence, /__Host-/);

  const warnRes = checkCookies({ 'set-cookie': ['sid=1; Secure'] }, { isHttps: true });
  assert.equal(warnRes.status, 'warn');
  assert.match(warnRes.evidence, /HttpOnly/);

  const passRes = checkCookies(
    { 'set-cookie': ['__Host-sid=1; Secure; HttpOnly; SameSite=Lax; Path=/'] },
    { isHttps: true }
  );
  assert.equal(passRes.status, 'pass');
});
