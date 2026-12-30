import { finding } from './index.js';
import {
  getHtmlLang,
  getMeta,
  getTags,
  getTitle,
  hasDoctype,
  hasJsonLd,
} from '../html.js';
import { detectVulnerableLibs } from '../data/vulnerable-libs.js';

function isCrossOrigin(rawUrl, baseUrl) {
  if (!rawUrl) return false;
  const trimmed = rawUrl.trim();
  if (trimmed.startsWith('data:') || trimmed.startsWith('blob:') || trimmed.startsWith('#')) {
    return false;
  }
  try {
    const resolved = new URL(trimmed, baseUrl);
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return false;
    return resolved.origin !== new URL(baseUrl).origin;
  } catch {
    return false;
  }
}

function extractSrcsetUrls(srcset) {
  if (!srcset) return [];
  return String(srcset)
    .split(',')
    .map((entry) => entry.trim().split(/\s+/)[0])
    .filter(Boolean);
}

export function checkContent(response, { isHttps, faviconFileOk = false, robotsText = null, sitemapOk = false }) {
  const html = response.text || '';
  const headers = response.headers || {};
  const finalUrl = response.url;
  const findings = [];

  // Mixed content (HTTPS only)
  if (!isHttps) {
    findings.push(finding('mixed_content', 'info'));
  } else {
    const active = [];
    const passive = [];

    for (const s of getTags(html, 'script')) {
      if (s.src && /^http:\/\//i.test(s.src.trim())) active.push(s.src.trim());
    }
    for (const f of getTags(html, 'iframe')) {
      if (f.src && /^http:\/\//i.test(f.src.trim())) active.push(f.src.trim());
    }
    for (const obj of getTags(html, 'object')) {
      if (obj.data && /^http:\/\//i.test(obj.data.trim())) active.push(obj.data.trim());
    }
    for (const emb of getTags(html, 'embed')) {
      if (emb.src && /^http:\/\//i.test(emb.src.trim())) active.push(emb.src.trim());
    }
    for (const l of getTags(html, 'link')) {
      const relTokens = (l.rel || '').toLowerCase().split(/\s+/);
      if (relTokens.includes('stylesheet') && l.href && /^http:\/\//i.test(l.href.trim())) {
        active.push(l.href.trim());
      }
    }
    for (const fm of getTags(html, 'form')) {
      if (fm.action && /^http:\/\//i.test(fm.action.trim())) {
        active.push(fm.action.trim());
      }
    }
    for (const tag of ['img', 'audio', 'video', 'source']) {
      for (const el of getTags(html, tag)) {
        if (el.src && /^http:\/\//i.test(el.src.trim())) passive.push(el.src.trim());
        for (const candidate of extractSrcsetUrls(el.srcset)) {
          if (/^http:\/\//i.test(candidate)) passive.push(candidate);
        }
      }
    }

    const all = [...active, ...passive];
    if (active.length > 0) {
      findings.push(
        finding(
          'mixed_content',
          'fail',
          { count: all.length, active: active.length },
          all.slice(0, 10).join('\n')
        )
      );
    } else if (passive.length > 0) {
      findings.push(
        finding(
          'mixed_content',
          'warn',
          { count: passive.length, active: 0 },
          passive.slice(0, 10).join('\n')
        )
      );
    } else {
      findings.push(finding('mixed_content', 'pass'));
    }
  }

  // SRI (Subresource Integrity)
  const missingSri = [];
  for (const s of getTags(html, 'script')) {
    if (s.src && isCrossOrigin(s.src, finalUrl) && !s.integrity) {
      missingSri.push(s.src.trim());
    }
  }
  for (const l of getTags(html, 'link')) {
    const relTokens = (l.rel || '').toLowerCase().split(/\s+/);
    if (relTokens.includes('stylesheet') && l.href && isCrossOrigin(l.href, finalUrl) && !l.integrity) {
      missingSri.push(l.href.trim());
    }
  }
  if (missingSri.length > 0) {
    findings.push(
      finding(
        'sri',
        'warn',
        { count: missingSri.length },
        missingSri.slice(0, 10).join('\n')
      )
    );
  } else {
    findings.push(finding('sri', 'pass'));
  }

  // Vulnerable JS libraries
  const scriptSrcs = getTags(html, 'script')
    .map((s) => s.src)
    .filter(Boolean);
  const libHits = detectVulnerableLibs(scriptSrcs);
  const generator = getMeta(html, 'generator');
  if (libHits.length > 0) {
    const evidence = libHits.map((h) => `${h.name} ${h.version} – ${h.cve}`).join('\n');
    const params = {
      count: libHits.length,
      generator: generator || '—',
    };
    findings.push(finding('vulnerable_libs', 'warn', params, evidence));
  } else {
    findings.push(
      finding('vulnerable_libs', 'pass', { generator: generator || '—' })
    );
  }

  // SEO: page status
  if (response.status >= 200 && response.status < 300) {
    findings.push(finding('page_status', 'pass', { status: response.status }));
  } else {
    findings.push(finding('page_status', 'fail', { status: response.status }));
  }

  // SEO: title
  const title = getTitle(html);
  if (!title) {
    findings.push(finding('title', 'fail'));
  } else if (title.length < 10 || title.length > 60) {
    findings.push(finding('title', 'warn', { length: title.length, title }));
  } else {
    findings.push(finding('title', 'pass', { length: title.length, title }));
  }

  // SEO: meta description
  const desc = getMeta(html, 'description');
  if (!desc) {
    findings.push(finding('meta_description', 'warn', { length: 0 }));
  } else if (desc.length < 50 || desc.length > 160) {
    findings.push(finding('meta_description', 'warn', { length: desc.length }));
  } else {
    findings.push(finding('meta_description', 'pass', { length: desc.length }));
  }

  // Viewport
  const viewport = getMeta(html, 'viewport');
  if (viewport && /width\s*=\s*device-width/i.test(viewport)) {
    findings.push(finding('viewport', 'pass'));
  } else {
    findings.push(finding('viewport', 'fail'));
  }

  // HTML lang
  const lang = getHtmlLang(html);
  if (lang) {
    findings.push(finding('html_lang', 'pass', { lang }));
  } else {
    findings.push(finding('html_lang', 'warn'));
  }

  // H1
  const h1Count = getTags(html, 'h1').length;
  if (h1Count === 1) {
    findings.push(finding('h1', 'pass', { count: 1 }));
  } else {
    findings.push(finding('h1', 'warn', { count: h1Count }));
  }

  // Image alt attributes
  const imgs = getTags(html, 'img');
  const missingAlt = imgs.filter((img) => !Object.prototype.hasOwnProperty.call(img, 'alt')).length;
  if (missingAlt === 0) {
    findings.push(finding('img_alt', 'pass', { total: imgs.length }));
  } else {
    findings.push(finding('img_alt', 'warn', { count: missingAlt, total: imgs.length }));
  }

  // Canonical
  const hasCanonical = getTags(html, 'link').some(
    (l) => (l.rel || '').toLowerCase().split(/\s+/).includes('canonical') && l.href
  );
  findings.push(finding('canonical', hasCanonical ? 'pass' : 'warn'));

  // Robots.txt & sitemap (passed in from file checks)
  if (robotsText !== null) {
    findings.push(finding('robots_txt', 'pass'));
  } else {
    findings.push(finding('robots_txt', 'warn'));
  }
  findings.push(finding('sitemap', sitemapOk ? 'pass' : 'warn'));

  // Noindex
  const metaRobots = getMeta(html, 'robots') || '';
  const xRobots = headers['x-robots-tag'] || '';
  if (/noindex/i.test(metaRobots) || /noindex/i.test(xRobots)) {
    findings.push(finding('noindex', 'warn'));
  } else {
    findings.push(finding('noindex', 'pass'));
  }

  // Open Graph
  const ogTitle = getMeta(html, 'og:title');
  const ogImage = getMeta(html, 'og:image');
  if (ogTitle && ogImage) {
    findings.push(finding('open_graph', 'pass'));
  } else {
    const missing = [];
    if (!ogTitle) missing.push('og:title');
    if (!ogImage) missing.push('og:image');
    findings.push(finding('open_graph', 'warn', { missing: missing.join(', ') }));
  }

  // Favicon
  const hasFaviconLink = getTags(html, 'link').some((l) =>
    (l.rel || '').toLowerCase().includes('icon')
  );
  findings.push(finding('favicon', hasFaviconLink || faviconFileOk ? 'pass' : 'warn'));

  // Charset
  const contentType = headers['content-type'] || '';
  const hasCharsetHeader = /charset\s*=/i.test(contentType);
  const hasMetaCharset = getTags(html, 'meta').some(
    (m) =>
      Object.prototype.hasOwnProperty.call(m, 'charset') ||
      ((m['http-equiv'] || '').toLowerCase() === 'content-type' &&
        /charset\s*=/i.test(m.content || ''))
  );
  findings.push(finding('charset', hasCharsetHeader || hasMetaCharset ? 'pass' : 'warn'));

  // Doctype
  findings.push(finding('doctype', hasDoctype(html) ? 'pass' : 'warn'));

  // Structured data (info-only)
  findings.push(finding('structured_data', hasJsonLd(html) ? 'pass' : 'info'));

  return findings;
}
