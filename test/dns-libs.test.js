import test from 'node:test';
import assert from 'node:assert/strict';
import { getDomainHierarchy, getRegistrableDomain } from '../src/checks/dns.js';
import { detectVulnerableLibs } from '../src/data/vulnerable-libs.js';

test('getRegistrableDomain and getDomainHierarchy handle subdomains and multi-part Polish/international TLDs', () => {
  assert.equal(getRegistrableDomain('cyber.nethat.pl'), 'nethat.pl');
  assert.deepEqual(getDomainHierarchy('cyber.nethat.pl'), ['cyber.nethat.pl', 'nethat.pl']);

  assert.equal(getRegistrableDomain('sklep.firma.com.pl'), 'firma.com.pl');
  assert.deepEqual(getDomainHierarchy('a.b.firma.com.pl'), [
    'a.b.firma.com.pl',
    'b.firma.com.pl',
    'firma.com.pl',
  ]);

  assert.equal(getRegistrableDomain('portal.urzad.waw.pl'), 'urzad.waw.pl');
  assert.equal(getRegistrableDomain('app.service.co.uk'), 'service.co.uk');
  assert.equal(getRegistrableDomain('nethat.pl'), 'nethat.pl');
});

test('detectVulnerableLibs catches WordPress query-string versions and avoids double-matching jquery-ui', () => {
  const hits = detectVulnerableLibs([
    '/wp-includes/js/jquery/jquery.min.js?ver=1.12.4',
    '/wp-includes/js/jquery/ui/jquery-ui.min.js?ver=1.12.1',
    'https://cdn.example.com/bootstrap.bundle.min.js?v=4.1.3',
    '/assets/dompurify-2.3.1.min.js',
    '/assets/jquery-3.7.1.min.js',
    '/assets/bootstrap.bundle.min.js?v=5.3.3',
  ]);

  const names = hits.map((h) => `${h.name}@${h.version}`);
  assert.deepEqual(names, [
    'jQuery@1.12.4',
    'jQuery UI@1.12.1',
    'Bootstrap@4.1.3',
    'DOMPurify@2.3.1',
  ]);
});
