import { finding } from './index.js';
import { fetchFollow, request } from '../http.js';

function isHtmlContentType(headers) {
  const ct = String(headers['content-type'] || '').toLowerCase();
  return ct.includes('text/html') || ct.includes('application/xhtml+xml');
}

function looksLikeHtmlBody(text) {
  return /^\s*<!doctype\s+html\b|^\s*<html\b/i.test(String(text || ''));
}

const SENSITIVE_PROBES = [
  {
    path: '/.git/HEAD',
    severity: 'fail',
    match: (res) => /^ref: refs\//m.test(res.text),
  },
  {
    path: '/.git/config',
    severity: 'fail',
    match: (res) => !isHtmlContentType(res.headers) && /^\[core\]/m.test(res.text),
  },
  {
    path: '/.env',
    severity: 'fail',
    match: (res) =>
      !isHtmlContentType(res.headers) &&
      !looksLikeHtmlBody(res.text) &&
      /^[A-Z_][A-Z0-9_]*=/m.test(res.text),
  },
  {
    path: '/.htpasswd',
    severity: 'fail',
    match: (res) =>
      !isHtmlContentType(res.headers) &&
      !looksLikeHtmlBody(res.text) &&
      /^[^:\s<>]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|[a-zA-Z0-9./]{13,})$/m.test(res.text),
  },
  {
    path: '/phpinfo.php',
    severity: 'fail',
    match: (res) => res.text.includes('PHP Version') && res.text.includes('phpinfo'),
  },
  {
    path: '/wp-config.php.bak',
    severity: 'fail',
    match: (res) => res.text.includes('DB_PASSWORD'),
  },
  {
    path: '/server-status',
    severity: 'warn',
    match: (res) => res.text.includes('Apache Server Status'),
  },
  {
    path: '/.DS_Store',
    severity: 'warn',
    match: (res) => {
      const b = res.body;
      return (
        b &&
        b.length >= 8 &&
        b[0] === 0x00 &&
        b[1] === 0x00 &&
        b[2] === 0x00 &&
        b[3] === 0x01 &&
        b[4] === 0x42 &&
        b[5] === 0x75 &&
        b[6] === 0x64 &&
        b[7] === 0x31
      );
    },
  },
];

async function runWithConcurrency(items, limit, fn) {
  const results = new Array(items.length);
  let idx = 0;

  async function worker() {
    while (idx < items.length) {
      const current = idx++;
      results[current] = await fn(items[current], current);
    }
  }

  const workers = Array.from({ length: Math.min(limit, items.length) }, () => worker());
  await Promise.all(workers);
  return results;
}

export async function checkSensitiveFiles(origin, { probes = true, allowPrivate = false } = {}) {
  if (!probes) {
    return finding('sensitive_files', 'info');
  }

  const hits = [];
  await runWithConcurrency(SENSITIVE_PROBES, 4, async (probe) => {
    try {
      const res = await request(origin + probe.path, {
        method: 'GET',
        timeout: 8000,
        maxBody: 64 * 1024,
        allowPrivate,
      });
      if (res.status === 200 && probe.match(res)) {
        hits.push({ path: probe.path, severity: probe.severity });
      }
    } catch {
      // Ignore network/timeout errors for individual probes.
    }
  });

  if (hits.length === 0) {
    return finding('sensitive_files', 'pass');
  }

  const hasFail = hits.some((h) => h.severity === 'fail');
  const paths = hits.map((h) => h.path).sort();
  return finding(
    'sensitive_files',
    hasFail ? 'fail' : 'warn',
    { count: paths.length, paths: paths.join(', ') },
    paths.join('\n')
  );
}

function isValidSecurityTxt(res) {
  return (
    res &&
    res.status === 200 &&
    !isHtmlContentType(res.headers) &&
    !looksLikeHtmlBody(res.text) &&
    /^\s*contact\s*:/im.test(res.text)
  );
}

function isValidSitemapXml(res) {
  return (
    res &&
    res.status === 200 &&
    /<(urlset|sitemapindex)\b/i.test(res.text)
  );
}

export async function fetchSiteFiles(origin, { allowPrivate = false } = {}) {
  const reqOpts = { timeout: 8000, maxBody: 128 * 1024, allowPrivate, maxRedirects: 3 };

  const [robotsRes, sitemapRes, secTxtRes, faviconRes] = await Promise.allSettled([
    fetchFollow(origin + '/robots.txt', reqOpts),
    fetchFollow(origin + '/sitemap.xml', reqOpts),
    fetchFollow(origin + '/.well-known/security.txt', reqOpts),
    fetchFollow(origin + '/favicon.ico', { ...reqOpts, maxBody: 32 * 1024 }),
  ]);

  let robotsText = null;
  if (
    robotsRes.status === 'fulfilled' &&
    robotsRes.value.response.status === 200 &&
    !isHtmlContentType(robotsRes.value.response.headers) &&
    !looksLikeHtmlBody(robotsRes.value.response.text)
  ) {
    robotsText = robotsRes.value.response.text;
  }

  let sitemapOk = false;
  if (robotsText && /^\s*sitemap\s*:\s*https?:\/\//im.test(robotsText)) {
    sitemapOk = true;
  } else if (sitemapRes.status === 'fulfilled' && isValidSitemapXml(sitemapRes.value.response)) {
    sitemapOk = true;
  } else {
    // Check common CMS / WordPress / Yoast sitemap locations
    for (const altPath of ['/wp-sitemap.xml', '/sitemap_index.xml']) {
      try {
        const alt = await fetchFollow(origin + altPath, reqOpts);
        if (isValidSitemapXml(alt.response)) {
          sitemapOk = true;
          break;
        }
      } catch {
        // Ignore fallback failure.
      }
    }
  }

  let secTxtOk =
    secTxtRes.status === 'fulfilled' && isValidSecurityTxt(secTxtRes.value.response);

  if (!secTxtOk) {
    try {
      const legacySec = await fetchFollow(origin + '/security.txt', reqOpts);
      secTxtOk = isValidSecurityTxt(legacySec.response);
    } catch {
      // Ignore fallback failure.
    }
  }

  const faviconFileOk =
    faviconRes.status === 'fulfilled' &&
    faviconRes.value.response.status === 200 &&
    !isHtmlContentType(faviconRes.value.response.headers) &&
    faviconRes.value.response.body.length > 0;

  return {
    robotsText,
    sitemapOk,
    securityTxtFinding: finding('security_txt', secTxtOk ? 'pass' : 'warn'),
    faviconFileOk,
  };
}
