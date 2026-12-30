import test from 'node:test';
import assert from 'node:assert/strict';
import { computeScore, scoreToGrade } from '../src/scoring.js';

test('computeScore weights categories, handles null categories, and caps critical fails at 49', () => {
  const perfect = computeScore([
    { id: 'a', category: 'security', weight: 10, severity: 'critical', status: 'pass' },
    { id: 'b', category: 'seo', weight: 5, severity: 'medium', status: 'pass' },
  ]);
  assert.equal(perfect.overall, 100);
  assert.equal(perfect.grade, 'A+');
  assert.equal(perfect.categories.dns.score, null);
  assert.equal(perfect.categories.performance.score, null);

  const criticalFail = computeScore([
    { id: 'https', category: 'security', weight: 1, severity: 'critical', status: 'fail' },
    { id: 'other', category: 'security', weight: 19, severity: 'low', status: 'pass' },
    { id: 'seo1', category: 'seo', weight: 10, severity: 'low', status: 'pass' },
  ]);
  assert.equal(criticalFail.overall, 49);
  assert.equal(criticalFail.grade, 'F');

  assert.equal(scoreToGrade(95), 'A+');
  assert.equal(scoreToGrade(85), 'A');
  assert.equal(scoreToGrade(75), 'B');
  assert.equal(scoreToGrade(65), 'C');
  assert.equal(scoreToGrade(50), 'D');
  assert.equal(scoreToGrade(49), 'F');
});
