import { finding } from './index.js';
import { request } from '../http.js';
import { getMeta } from '../html.js';

export function parseHsts(header) {
  if (!header) return null;
  const maxAgeMatch = String(header).match(/max-age\s*=\s*"?(\d+)"?/i);
  if (!maxAgeMatch) return null;
  const maxAge = Number(maxAgeMatch[1]);
  const includeSubDomains = /\bincludesubdomains\b/i.test(header);
  const preload = /\bpreload\b/i.test(header);
  return { maxAge, includeSubDomains, preload };
}

export function parseCspDirectives(header) {
  const directives = new Map();
  if (!header) return directives;
  for (const part of String(header).split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const name = tokens[0].toLowerCase();
    // Per CSP spec, duplicate directive names within the same policy are ignored after the first
    if (!directives.has(name)) {
      directives.set(name, tokens.slice(1));
    }
  }
  return directives;
}

function analyzeSingleCspPolicy(policyStr) {
  const directives = parseCspDirectives(policyStr);
  const scriptSrc =
    directives.get('script-src-elem') ||
    directives.get('script-src') ||
    directives.get('default-src') ||
    [];
  const lower = scriptSrc.map((t) => t.toLowerCase());
  const issues = [];

  const hasStrictDynamic = lower.includes("'strict-dynamic'");
  const hasNonceOrHash = lower.some(
    (t) =>
      t.startsWith("'nonce-") ||
      t.startsWith("'sha256-") ||
      t.startsWith("'sha384-") ||
      t.startsWith("'sha512-")
  );

  if (lower.includes("'unsafe-inline'") && !hasNonceOrHash && !hasStrictDynamic) {
    issues.push("'unsafe-inline'");
  }
  if (lower.includes("'unsafe-eval'")) {
    issues.push("'unsafe-eval'");
  }
  if (!hasStrictDynamic) {
    if (lower.includes('*')) {
      issues.push('*');
    }
    if (lower.includes('data:')) {
      issues.push('data:');
    }
    if (lower.includes('http:') || lower.includes('https:')) {
      issues.push('https:/http:');
    }
  }

  return {
    directives,
    hasFrameAncestors: directives.has('frame-ancestors'),
    issues,
  };
}

export function analyzeCsp(cspHeader) {
  const policies = String(cspHeader || '')
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);

  if (!policies.length) {
    return { directives: new Map(), hasFrameAncestors: false, issues: [] };
  }

  const analyzed = policies.map(analyzeSingleCspPolicy);
  // Multiple CSP policies intersect: framing is restricted if ANY policy sets frame-ancestors,
  // and script execution is safe if AT LEAST ONE enforced policy has zero script issues.
  const hasFrameAncestors = analyzed.some((a) => a.hasFrameAncestors);
  const cleanPolicy = analyzed.find((a) => a.issues.length === 0);
  const chosen = cleanPolicy || analyzed[0];

  return {
    directives: chosen.directives,
    hasFrameAncestors,
    issues: cleanPolicy ? [] : chosen.issues,
  };
}

const VALID_REFERRER_POLICIES = new Set([
  'no-referrer',
  'no-referrer-when-downgrade',
  'same-origin',
  'origin',
  'strict-origin',
  'origin-when-cross-origin',
  'strict-origin-when-cross-origin',
  'unsafe-url',
]);

function parseEffectiveReferrerPolicy(rawHeader) {
  if (!rawHeader) return null;
  const tokens = String(rawHeader)
    .split(',')
    .map((t) => t.trim().toLowerCase())
    .filter((t) => VALID_REFERRER_POLICIES.has(t));
  return tokens.length ? tokens[tokens.length - 1] : null;
}

function normalizeXfo(rawXfo) {
  if (!rawXfo) return '';
  const parts = String(rawXfo)
    .split(',')
    .map((p) => p.trim().toUpperCase())
    .filter(Boolean);
  const unique = [...new Set(parts)];
  return unique.length === 1 ? unique[0] : parts.join(', ');
}

export function checkHeaders(headers, { isHttps, html = '' } = {}) {
  const findings = [];

  // HSTS
  if (!isHttps) {
    findings.push(finding('hsts', 'info'));
  } else {
    const hstsRaw = headers['strict-transport-security'];
    const parsed = parseHsts(hstsRaw);
    if (!parsed) {
      findings.push(finding('hsts', 'fail'));
    } else if (parsed.maxAge < 15552000) {
      findings.push(finding('hsts', 'warn', parsed, hstsRaw));
    } else {
      findings.push(finding('hsts', 'pass', parsed, hstsRaw));
    }
  }

  // CSP (HTTP header + <meta http-equiv="Content-Security-Policy"> fallback)
  const cspRaw = headers['content-security-policy'];
  const cspReportOnly = headers['content-security-policy-report-only'];
  const metaCsp = !cspRaw && html ? getMeta(html, 'content-security-policy') : null;
  let hasFrameAncestors = false;

  if (cspRaw) {
    const analysis = analyzeCsp(cspRaw);
    hasFrameAncestors = analysis.hasFrameAncestors;
    if (analysis.issues.length > 0) {
      findings.push(
        finding('csp', 'warn', { issues: analysis.issues.join(', ') }, cspRaw)
      );
    } else {
      findings.push(finding('csp', 'pass', {}, cspRaw));
    }
  } else if (metaCsp) {
    const analysis = analyzeCsp(metaCsp);
    if (analysis.issues.length > 0) {
      findings.push(
        finding('csp', 'warn', { issues: `<meta>: ${analysis.issues.join(', ')}` }, metaCsp)
      );
    } else {
      findings.push(
        finding('csp', 'warn', { issues: '<meta http-equiv>' }, metaCsp)
      );
    }
  } else if (cspReportOnly) {
    findings.push(finding('csp', 'warn', { issues: 'report-only' }, cspReportOnly));
  } else {
    findings.push(finding('csp', 'fail'));
  }

  // Clickjacking (X-Frame-Options or HTTP CSP frame-ancestors; meta CSP cannot enforce frame-ancestors)
  const xfo = normalizeXfo(headers['x-frame-options']);
  if (xfo === 'DENY' || xfo === 'SAMEORIGIN' || hasFrameAncestors) {
    const value = hasFrameAncestors ? 'CSP frame-ancestors' : xfo;
    findings.push(finding('clickjacking', 'pass', { value }));
  } else {
    findings.push(finding('clickjacking', 'fail', {}, xfo || null));
  }

  // X-Content-Type-Options
  const xctoParts = String(headers['x-content-type-options'] || '')
    .split(',')
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);
  const xcto = [...new Set(xctoParts)].join(', ');
  if (xcto === 'nosniff') {
    findings.push(finding('x_content_type_options', 'pass'));
  } else {
    findings.push(finding('x_content_type_options', 'fail', {}, xcto || null));
  }

  // Referrer-Policy
  const effectiveRp = parseEffectiveReferrerPolicy(headers['referrer-policy']);
  const rawRp = String(headers['referrer-policy'] || '').trim();
  if (
    !effectiveRp ||
    effectiveRp === 'unsafe-url' ||
    effectiveRp === 'no-referrer-when-downgrade'
  ) {
    findings.push(
      finding('referrer_policy', 'warn', { policy: effectiveRp || rawRp || '—' }, rawRp || null)
    );
  } else {
    findings.push(finding('referrer_policy', 'pass', { policy: effectiveRp }));
  }

  // Permissions-Policy
  const pp = headers['permissions-policy'];
  if (pp && String(pp).trim()) {
    findings.push(finding('permissions_policy', 'pass'));
  } else {
    findings.push(finding('permissions_policy', 'warn'));
  }

  // Cross-Origin-Opener-Policy
  const coop = String(headers['cross-origin-opener-policy'] || '').trim();
  if (coop) {
    findings.push(finding('coop', 'pass', { value: coop }));
  } else {
    findings.push(finding('coop', 'warn'));
  }

  // Server disclosure
  const disclosed = [];
  if (headers.server && /\d/.test(String(headers.server))) {
    disclosed.push(`Server: ${headers.server}`);
  }
  for (const h of [
    ['x-powered-by', 'X-Powered-By'],
    ['x-aspnet-version', 'X-AspNet-Version'],
    ['x-aspnetmvc-version', 'X-AspNetMvc-Version'],
    ['x-generator', 'X-Generator'],
  ]) {
    if (headers[h[0]]) {
      disclosed.push(`${h[1]}: ${headers[h[0]]}`);
    }
  }
  if (disclosed.length > 0) {
    findings.push(
      finding(
        'server_disclosure',
        'warn',
        { headers: disclosed.join(', ') },
        disclosed.join('\n')
      )
    );
  } else {
    findings.push(finding('server_disclosure', 'pass'));
  }

  return findings;
}

export async function checkCors(
  finalUrl,
  { allowPrivate = false, timeout = 8000, initialHeaders = {} } = {}
) {
  const evilOrigin = 'https://evil.example';
  const initAcao = String(initialHeaders['access-control-allow-origin'] || '').trim();
  const initAcac =
    String(initialHeaders['access-control-allow-credentials'] || '')
      .trim()
      .toLowerCase() === 'true';

  if (initAcao === '*' && initAcac) {
    return finding(
      'cors',
      'fail',
      { acao: initAcao, acac: 'true' },
      `Access-Control-Allow-Origin: ${initAcao}\nAccess-Control-Allow-Credentials: true`
    );
  }

  try {
    const res = await request(finalUrl, {
      method: 'GET',
      headers: { Origin: evilOrigin },
      timeout,
      maxBody: 4096,
      allowPrivate,
    });
    const acao = String(res.headers['access-control-allow-origin'] || '').trim();
    const acac =
      String(res.headers['access-control-allow-credentials'] || '')
        .trim()
        .toLowerCase() === 'true';

    if (!acao) {
      return finding('cors', 'pass');
    }
    if ((acao === evilOrigin && acac) || (acao === '*' && acac)) {
      return finding(
        'cors',
        'fail',
        { acao, acac: String(acac) },
        `Access-Control-Allow-Origin: ${acao}\nAccess-Control-Allow-Credentials: ${acac}`
      );
    }
    if (acao === evilOrigin) {
      return finding(
        'cors',
        'warn',
        { acao },
        `Access-Control-Allow-Origin: ${acao}`
      );
    }
    return finding('cors', 'pass', { acao });
  } catch (err) {
    return finding('cors', 'info', { error: err.message });
  }
}
