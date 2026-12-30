import test from 'node:test';
import assert from 'node:assert/strict';
import { CHECK_IDS } from '../src/checks/index.js';
import { messages } from '../public/i18n/messages.js';

function keysOf(obj) {
  return Object.keys(obj).sort();
}

function placeholders(str) {
  const matches = String(str).match(/\{\w+\}/g) || [];
  return [...new Set(matches)].sort();
}

test('all CHECK_IDS exist in both en and pl with required keys', () => {
  for (const lang of ['en', 'pl']) {
    for (const id of CHECK_IDS) {
      const entry = messages[lang].checks[id];
      assert.ok(entry, `Missing ${lang}.checks.${id}`);
      for (const req of ['title', 'pass', 'fail', 'fix']) {
        assert.equal(typeof entry[req], 'string', `Missing ${lang}.checks.${id}.${req}`);
        assert.ok(entry[req].trim().length > 0, `Empty ${lang}.checks.${id}.${req}`);
      }
    }
  }
});

test('en and pl have identical key sets for checks, ui, categories, status, severity, errors', () => {
  assert.deepEqual(keysOf(messages.en.checks), keysOf(messages.pl.checks));
  assert.deepEqual(keysOf(messages.en.categories), keysOf(messages.pl.categories));
  assert.deepEqual(keysOf(messages.en.status), keysOf(messages.pl.status));
  assert.deepEqual(keysOf(messages.en.severity), keysOf(messages.pl.severity));
  assert.deepEqual(keysOf(messages.en.ui), keysOf(messages.pl.ui));
  assert.deepEqual(keysOf(messages.en.ui.errors), keysOf(messages.pl.ui.errors));
  assert.deepEqual(keysOf(messages.en.ui.csvColumns), keysOf(messages.pl.ui.csvColumns));
  assert.deepEqual(keysOf(messages.en.ui.cli), keysOf(messages.pl.ui.cli));
  assert.deepEqual(keysOf(messages.en.ui.externalTools), keysOf(messages.pl.ui.externalTools));

  for (const id of CHECK_IDS) {
    assert.deepEqual(
      keysOf(messages.en.checks[id]),
      keysOf(messages.pl.checks[id]),
      `Key mismatch in check ${id}`
    );
  }
});

test('en and pl placeholders match for every check string', () => {
  for (const id of CHECK_IDS) {
    for (const key of Object.keys(messages.en.checks[id])) {
      assert.deepEqual(
        placeholders(messages.en.checks[id][key]),
        placeholders(messages.pl.checks[id][key]),
        `Placeholder mismatch in checks.${id}.${key}`
      );
    }
  }
});
