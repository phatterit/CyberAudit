export const CATEGORY_WEIGHTS = {
  security: 0.45,
  seo: 0.25,
  performance: 0.2,
  dns: 0.1,
};

const STATUS_POINTS = {
  pass: 1,
  warn: 0.5,
  fail: 0,
};

export function scoreToGrade(score) {
  if (score === null || score === undefined) return 'N/A';
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 75) return 'B';
  if (score >= 65) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

export function computeScore(findings) {
  const categories = {};
  for (const cat of Object.keys(CATEGORY_WEIGHTS)) {
    categories[cat] = {
      score: null,
      pass: 0,
      warn: 0,
      fail: 0,
      info: 0,
      _sum: 0,
      _weight: 0,
    };
  }

  const counts = { pass: 0, warn: 0, fail: 0, info: 0, error: 0 };
  let criticalFail = false;

  for (const f of findings) {
    if (f.status in counts) counts[f.status]++;
    const bucket = categories[f.category];
    if (!bucket) continue;

    if (f.status === 'pass') bucket.pass++;
    else if (f.status === 'warn') bucket.warn++;
    else if (f.status === 'fail') bucket.fail++;
    else bucket.info++;

    if (f.status === 'fail' && f.severity === 'critical') {
      criticalFail = true;
    }

    if (f.weight > 0 && Object.prototype.hasOwnProperty.call(STATUS_POINTS, f.status)) {
      bucket._sum += f.weight * STATUS_POINTS[f.status];
      bucket._weight += f.weight;
    }
  }

  let weightedSum = 0;
  let totalCatWeight = 0;

  for (const [cat, catWeight] of Object.entries(CATEGORY_WEIGHTS)) {
    const b = categories[cat];
    if (b._weight > 0) {
      b.score = Math.round((100 * b._sum) / b._weight);
      weightedSum += b.score * catWeight;
      totalCatWeight += catWeight;
    } else {
      b.score = null;
    }
    delete b._sum;
    delete b._weight;
  }

  let overall = totalCatWeight > 0 ? Math.round(weightedSum / totalCatWeight) : null;
  if (overall !== null && criticalFail) {
    overall = Math.min(overall, 49);
  }

  return {
    overall,
    grade: scoreToGrade(overall),
    categories,
    counts,
  };
}
