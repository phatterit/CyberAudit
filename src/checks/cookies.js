import { finding } from './index.js';

export function parseCookie(header) {
  const parts = String(header || '')
    .split(';')
    .map((p) => p.trim())
    .filter(Boolean);
  if (!parts.length) return null;
  const first = parts[0];
  const eq = first.indexOf('=');
  const name = eq === -1 ? first : first.slice(0, eq).trim();
  const attrsRaw = parts.slice(1);
  const attrs = attrsRaw.map((p) => p.toLowerCase());
  const secure = attrs.includes('secure');
  const httpOnly = attrs.includes('httponly');
  const sameSiteAttr = attrs.find((a) => a.startsWith('samesite='));
  const sameSite = sameSiteAttr ? sameSiteAttr.split('=')[1].trim() : null;
  const pathAttr = attrs.find((a) => a.startsWith('path='));
  const path = pathAttr ? pathAttr.slice(5).trim() : null;
  const hasDomain = attrs.some((a) => a.startsWith('domain='));

  return {
    name: name || '(unnamed)',
    secure,
    httpOnly,
    sameSite,
    path,
    hasDomain,
  };
}

export function checkCookies(headers, { isHttps, collectedCookies = null } = {}) {
  const entries = [];
  const seenNames = new Map();

  if (Array.isArray(collectedCookies) && collectedCookies.length > 0) {
    for (const item of collectedCookies) {
      const parsed = parseCookie(item.raw);
      if (!parsed) continue;
      // Keep the latest Set-Cookie definition per cookie name across redirect hops
      seenNames.set(parsed.name, { cookie: parsed, hopIsHttps: Boolean(item.isHttps) });
    }
    entries.push(...seenNames.values());
  } else {
    const rawCookies = Array.isArray(headers['set-cookie']) ? headers['set-cookie'] : [];
    for (const raw of rawCookies) {
      const parsed = parseCookie(raw);
      if (parsed) entries.push({ cookie: parsed, hopIsHttps: Boolean(isHttps) });
    }
  }

  if (entries.length === 0) {
    return finding('cookies', 'info');
  }

  let hasFail = false;
  let hasWarn = false;
  const lines = [];

  for (const { cookie, hopIsHttps } of entries) {
    const issues = [];
    const effectiveHttps = Boolean(isHttps || hopIsHttps);

    if (effectiveHttps && !cookie.secure) {
      issues.push('missing Secure');
      hasFail = true;
    }
    if (cookie.sameSite === 'none' && !cookie.secure) {
      if (!issues.includes('missing Secure')) issues.push('SameSite=None without Secure');
      hasFail = true;
    }
    if (cookie.name.startsWith('__Secure-') && !cookie.secure) {
      issues.push('__Secure- prefix without Secure');
      hasFail = true;
    }
    if (
      cookie.name.startsWith('__Host-') &&
      (!cookie.secure || cookie.hasDomain || cookie.path !== '/')
    ) {
      issues.push('invalid __Host- prefix attributes');
      hasFail = true;
    }
    if (!cookie.httpOnly) {
      issues.push('missing HttpOnly');
      hasWarn = true;
    }
    if (!cookie.sameSite) {
      issues.push('missing SameSite');
      hasWarn = true;
    }
    if (issues.length > 0) {
      lines.push(`${cookie.name}: ${issues.join(', ')}`);
    }
  }

  const count = entries.length;
  if (hasFail) {
    return finding('cookies', 'fail', { count, issues: lines.length }, lines.join('\n'));
  }
  if (hasWarn) {
    return finding('cookies', 'warn', { count, issues: lines.length }, lines.join('\n'));
  }
  return finding('cookies', 'pass', { count });
}
