import { performance } from 'node:perf_hooks';
import net from 'node:net';
import { assertPublicHost, makeError, normalizeIPHost } from './net-guard.js';
import { fetchFollow, request } from './http.js';
import { computeScore } from './scoring.js';
import { CHECK_IDS, finding } from './checks/index.js';
import { buildTlsFindings, inspectTls, probeLegacyTls } from './checks/tls.js';
import { checkCors, checkHeaders } from './checks/headers.js';
import { checkCookies } from './checks/cookies.js';
import { checkContent } from './checks/content.js';
import { checkSensitiveFiles, fetchSiteFiles } from './checks/files.js';
import { checkDns } from './checks/dns.js';
import { checkPerformance } from './checks/performance.js';

export const TOOL_VERSION = '1.0.0';
const MAX_SCAN_MS = 60_000;

export function normalizeTarget(input) {
  let raw = String(input || '').trim().replace(/^["']+|["']+$/g, '').trim();
  if (!raw) {
    throw makeError('INVALID_URL', 'URL is required');
  }

  let autoScheme = false;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw)) {
    const portMatch = raw.match(/^[^/]+:(\d+)(?:\/|$)/);
    if (portMatch && portMatch[1] === '80') {
      raw = 'http://' + raw;
    } else {
      raw = 'https://' + raw;
      autoScheme = true;
    }
  }

  let parsed;
  try {
    parsed = new URL(raw);
  } catch (err) {
    throw makeError('INVALID_URL', `Invalid URL: ${input}`, err);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw makeError('INVALID_URL', 'Only http:// and https:// URLs are supported');
  }

  if (parsed.username || parsed.password) {
    throw makeError('INVALID_URL', 'URLs with embedded credentials are not allowed');
  }

  const cleanHost = normalizeIPHost(parsed.hostname);
  if (
    !cleanHost ||
    cleanHost.startsWith('.') ||
    cleanHost.includes('..') ||
    /\s/.test(cleanHost)
  ) {
    throw makeError('INVALID_URL', 'URL contains an invalid hostname');
  }

  if (net.isIP(cleanHost) === 0 && cleanHost.endsWith('.')) {
    parsed.hostname = cleanHost.replace(/\.+$/, '');
  }

  parsed.hash = '';
  return { url: parsed, autoScheme };
}

async function checkHttpRedirect(finalUrlObj, { allowPrivate, timeout, httpsWorking }) {
  if (!httpsWorking) {
    return finding('http_redirect', 'info');
  }
  // Skip port-80 redirect probe when target uses a custom non-443 HTTPS port
  if (finalUrlObj.port && finalUrlObj.port !== '443') {
    return finding('http_redirect', 'info');
  }

  const hostname = finalUrlObj.hostname;
  const hostPart = hostname.includes(':') && !hostname.startsWith('[')
    ? `[${hostname}]`
    : hostname;

  let currentUrl = `http://${hostPart}/`;
  let firstRedirectStatus = null;

  try {
    for (let hop = 0; hop < 5; hop++) {
      const res = await request(currentUrl, {
        method: 'GET',
        timeout: Math.min(timeout, 8000),
        maxBody: 4096,
        allowPrivate,
      });
      const loc = res.headers.location || '';

      if ([301, 302, 303, 307, 308].includes(res.status) && loc) {
        if (!firstRedirectStatus) firstRedirectStatus = res.status;
        let nextUrl;
        try {
          nextUrl = new URL(loc, currentUrl);
        } catch {
          return finding('http_redirect', 'info', { status: res.status });
        }

        if (nextUrl.protocol === 'https:') {
          return finding('http_redirect', 'pass', {
            status: firstRedirectStatus,
            location: nextUrl.href,
          });
        }
        if (nextUrl.protocol === 'http:') {
          currentUrl = nextUrl.href;
          continue;
        }
      }

      if (res.status >= 200 && res.status < 300) {
        return finding('http_redirect', 'fail', { status: res.status });
      }
      return finding('http_redirect', 'info', { status: res.status });
    }
    return finding('http_redirect', 'info');
  } catch {
    return finding('http_redirect', 'info');
  }
}

function safeRun(id, fn) {
  try {
    return fn();
  } catch (err) {
    return [finding(id, 'error', { message: err?.message || 'Unexpected error' })];
  }
}

async function runScanInternal(input, opts = {}) {
  const {
    allowPrivate = false,
    probes = true,
    timeout = 15000,
    onProgress = null,
  } = opts;

  const notify = (step) => {
    if (typeof onProgress === 'function') {
      try {
        onProgress(step);
      } catch {
        // Ignore progress callback failures.
      }
    }
  };

  const startedAt = new Date().toISOString();
  const startMs = performance.now();

  notify('validate');
  const { url: targetUrl, autoScheme } = normalizeTarget(input);

  await assertPublicHost(targetUrl.hostname, allowPrivate);

  notify('fetch');
  let fetchResult;
  try {
    fetchResult = await fetchFollow(targetUrl.href, { timeout, allowPrivate });
  } catch (err) {
    if (err.code === 'BLOCKED_TARGET' || err.code === 'INVALID_URL' || err.code === 'DNS_FAILED') {
      throw err;
    }
    if (autoScheme && targetUrl.protocol === 'https:') {
      const httpUrl = new URL(targetUrl.href);
      httpUrl.protocol = 'http:';
      try {
        fetchResult = await fetchFollow(httpUrl.href, { timeout, allowPrivate });
      } catch (err2) {
        if (err2.code === 'BLOCKED_TARGET' || err2.code === 'INVALID_URL') {
          throw err2;
        }
        throw makeError('UNREACHABLE', `Could not connect to ${targetUrl.hostname}`, err2);
      }
    } else {
      throw makeError('UNREACHABLE', `Could not connect to ${targetUrl.hostname}`, err);
    }
  }

  const { response, chain, collectedCookies = [] } = fetchResult;
  const finalUrlObj = new URL(response.url);
  const isHttps = finalUrlObj.protocol === 'https:';
  const origin = finalUrlObj.origin;

  notify('analyze');
  const [tlsRes, legacyRes, httpRedirectRes, dnsRes, siteFilesRes, sensitiveRes, corsRes] =
    await Promise.allSettled([
      isHttps ? inspectTls(finalUrlObj, { allowPrivate, timeout: Math.min(timeout, 8000) }) : Promise.resolve(null),
      isHttps ? probeLegacyTls(finalUrlObj, { allowPrivate, timeout: 5000 }) : Promise.resolve(false),
      checkHttpRedirect(finalUrlObj, { allowPrivate, timeout, httpsWorking: isHttps }),
      checkDns(finalUrlObj.hostname),
      fetchSiteFiles(origin, { allowPrivate }),
      checkSensitiveFiles(origin, { probes, allowPrivate }),
      checkCors(response.url, {
        allowPrivate,
        timeout: Math.min(timeout, 8000),
        initialHeaders: response.headers,
      }),
    ]);

  const tlsInfo = tlsRes.status === 'fulfilled' ? tlsRes.value : null;
  const legacySupported = legacyRes.status === 'fulfilled' ? legacyRes.value : false;
  const siteFiles =
    siteFilesRes.status === 'fulfilled'
      ? siteFilesRes.value
      : {
          robotsText: null,
          sitemapOk: false,
          securityTxtFinding: finding('security_txt', 'warn'),
          faviconFileOk: false,
        };

  notify('score');
  const collected = [];

  // HTTPS check
  collected.push(finding('https', isHttps ? 'pass' : 'fail'));

  // HTTP -> HTTPS redirect
  if (httpRedirectRes.status === 'fulfilled') {
    collected.push(httpRedirectRes.value);
  } else {
    collected.push(finding('http_redirect', 'error', { message: httpRedirectRes.reason?.message || 'Error' }));
  }

  // TLS checks
  collected.push(...safeRun('tls_cert_valid', () => buildTlsFindings({ isHttps, tlsInfo, legacySupported })));

  // Security headers (including meta CSP fallback awareness)
  collected.push(...safeRun('csp', () => checkHeaders(response.headers, { isHttps, html: response.text })));

  // Cookies (across redirect chain + final response)
  collected.push(
    ...safeRun('cookies', () => [checkCookies(response.headers, { isHttps, collectedCookies })])
  );

  // CORS
  if (corsRes.status === 'fulfilled') {
    collected.push(corsRes.value);
  } else {
    collected.push(finding('cors', 'error', { message: corsRes.reason?.message || 'Error' }));
  }

  // Content & SEO checks
  collected.push(
    ...safeRun('title', () =>
      checkContent(response, {
        isHttps,
        faviconFileOk: siteFiles.faviconFileOk,
        robotsText: siteFiles.robotsText,
        sitemapOk: siteFiles.sitemapOk,
      })
    )
  );

  // Sensitive files & security.txt
  if (sensitiveRes.status === 'fulfilled') {
    collected.push(sensitiveRes.value);
  } else {
    collected.push(finding('sensitive_files', 'error', { message: sensitiveRes.reason?.message || 'Error' }));
  }
  collected.push(siteFiles.securityTxtFinding);

  // DNS checks
  if (dnsRes.status === 'fulfilled') {
    collected.push(...dnsRes.value);
  } else {
    collected.push(finding('dns_spf', 'error', { message: dnsRes.reason?.message || 'Error' }));
  }

  // Performance checks
  collected.push(...safeRun('response_time', () => checkPerformance(response, { chain, isHttps, tlsInfo })));

  // Order findings consistently according to CHECK_IDS
  const order = new Map(CHECK_IDS.map((id, i) => [id, i]));
  collected.sort((a, b) => (order.get(a.id) ?? 999) - (order.get(b.id) ?? 999));

  const score = computeScore(collected);
  const durationMs = Math.round(performance.now() - startMs);

  return {
    tool: { name: 'CyberAudit', version: TOOL_VERSION },
    target: targetUrl.href,
    finalUrl: response.url,
    scannedAt: startedAt,
    durationMs,
    meta: {
      status: response.status,
      ip: response.remoteAddress || tlsInfo?.remoteAddress || null,
      server: response.headers.server || null,
      redirectChain: chain,
      tls: tlsInfo
        ? {
            protocol: tlsInfo.protocol,
            alpn: tlsInfo.alpn,
            issuer: tlsInfo.issuer,
            validTo: tlsInfo.validTo,
            daysLeft: tlsInfo.daysLeft,
          }
        : null,
    },
    score,
    findings: collected,
  };
}

export async function scan(input, opts = {}) {
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(makeError('TIMEOUT', `Scan exceeded maximum duration of ${MAX_SCAN_MS / 1000}s`));
    }, MAX_SCAN_MS);
    if (timer.unref) timer.unref();
  });

  try {
    return await Promise.race([runScanInternal(input, opts), timeoutPromise]);
  } finally {
    clearTimeout(timer);
  }
}
