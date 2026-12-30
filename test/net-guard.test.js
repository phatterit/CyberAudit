import test from 'node:test';
import assert from 'node:assert/strict';
import { isPrivateIP } from '../src/net-guard.js';
import { scan } from '../src/scanner.js';
import { startFixture } from './helpers/fixture-server.js';

test('isPrivateIP classifies private and public IPv4/IPv6 addresses accurately', () => {
  const privateCases = [
    '0.0.0.0',
    '10.0.0.1',
    '100.64.0.1',
    '127.0.0.1',
    '169.254.169.254',
    '172.16.0.5',
    '192.0.0.1',
    '192.168.1.10',
    '198.18.0.1',
    '224.0.0.1',
    '::',
    '::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
    'fc00::1',
    'fd00::1',
    'fe80::1',
  ];
  for (const ip of privateCases) {
    assert.equal(isPrivateIP(ip), true, `Expected ${ip} to be private`);
  }

  const publicCases = ['8.8.8.8', '1.1.1.1', '93.184.216.34', '2606:4700::1111'];
  for (const ip of publicCases) {
    assert.equal(isPrivateIP(ip), false, `Expected ${ip} to be public`);
  }
});

test('scanning localhost without allowPrivate rejects with BLOCKED_TARGET', async () => {
  const fixture = await startFixture('bad');
  try {
    await assert.rejects(
      () => scan(fixture.url, { allowPrivate: false }),
      (err) => err.code === 'BLOCKED_TARGET'
    );
  } finally {
    await fixture.close();
  }
});
