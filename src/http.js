import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import zlib from 'node:zlib';
import { performance } from 'node:perf_hooks';
import {
  assertAllowedIfIPLiteral,
  makeError,
  normalizeIPHost,
  safeLookup,
} from './net-guard.js';

export const USER_AGENT = 'CyberAudit/1.0 (+website quality & security scanner)';

function normalizeHeaders(raw) {
  const out = {};
  for (const [k, v] of Object.entries(raw || {})) {
    const key = k.toLowerCase();
    if (key === 'set-cookie') {
      out[key] = Array.isArray(v) ? v : v != null ? [String(v)] : [];
    } else {
      out[key] = Array.isArray(v) ? v.join(', ') : v;
    }
  }
  if (!out['set-cookie']) out['set-cookie'] = [];
  return out;
}

function decompressSingle(buffer, enc) {
  if (!buffer || buffer.length === 0 || !enc || enc === 'identity') {
    return buffer;
  }
  if (enc === 'gzip' || enc === 'x-gzip') {
    return zlib.gunzipSync(buffer);
  }
  if (enc === 'br') {
    return zlib.brotliDecompressSync(buffer);
  }
  if (enc === 'deflate') {
    try {
      return zlib.inflateSync(buffer);
    } catch {
      return zlib.inflateRawSync(buffer);
    }
  }
  if (enc === 'zstd' && typeof zlib.zstdDecompressSync === 'function') {
    return zlib.zstdDecompressSync(buffer);
  }
  return buffer;
}

function decompressBody(buffer, contentEncoding) {
  const rawEnc = String(contentEncoding || '').toLowerCase().trim();
  if (!buffer || buffer.length === 0 || !rawEnc || rawEnc === 'identity') {
    return { buffer, encoding: rawEnc || 'identity' };
  }

  const stages = rawEnc
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s && s !== 'identity');

  if (stages.length === 0) {
    return { buffer, encoding: 'identity' };
  }

  try {
    let current = buffer;
    for (let i = stages.length - 1; i >= 0; i--) {
      current = decompressSingle(current, stages[i]);
    }
    return { buffer: current, encoding: stages[stages.length - 1] };
  } catch {
    return { buffer, encoding: rawEnc };
  }
}

function detectCharset(contentType, buffer) {
  const headerMatch = String(contentType || '').match(/charset\s*=\s*["']?([a-zA-Z0-9._-]+)/i);
  if (headerMatch) {
    return headerMatch[1].toLowerCase();
  }

  const ct = String(contentType || '').toLowerCase();
  if (buffer && buffer.length > 0 && (!ct || ct.includes('html') || ct.includes('xml'))) {
    const headPreview = buffer.subarray(0, Math.min(buffer.length, 2048)).toString('latin1');
    const metaMatch =
      headPreview.match(/<meta\b[^>]*?\bcharset\s*=\s*["']?\s*([a-zA-Z0-9._-]+)/i) ||
      headPreview.match(/<\?xml\b[^>]*?\bencoding\s*=\s*["']([a-zA-Z0-9._-]+)/i);
    if (metaMatch) {
      return metaMatch[1].toLowerCase();
    }
  }

  return 'utf-8';
}

function isBinaryContentType(contentType) {
  const ct = String(contentType || '').toLowerCase().split(';')[0].trim();
  if (!ct) return false;
  if (
    ct.startsWith('image/') &&
    ct !== 'image/svg+xml'
  ) {
    return true;
  }
  if (ct.startsWith('video/') || ct.startsWith('audio/') || ct.startsWith('font/')) {
    return true;
  }
  return [
    'application/octet-stream',
    'application/pdf',
    'application/zip',
    'application/gzip',
    'application/x-gzip',
    'application/x-tar',
    'application/x-7z-compressed',
    'application/x-rar-compressed',
  ].includes(ct);
}

function decodeText(buffer, contentType) {
  if (!buffer || buffer.length === 0 || isBinaryContentType(contentType)) {
    return '';
  }
  const charset = detectCharset(contentType, buffer);
  if (charset === 'utf-8' || charset === 'utf8') {
    return buffer.toString('utf8');
  }
  try {
    return new TextDecoder(charset).decode(buffer);
  } catch {
    return buffer.toString('utf8');
  }
}

export function request(urlInput, opts = {}) {
  const {
    method = 'GET',
    headers = {},
    timeout = 15000,
    maxBody = 5 * 1024 * 1024,
    allowPrivate = false,
  } = opts;

  let parsed;
  try {
    parsed = urlInput instanceof URL ? urlInput : new URL(urlInput);
  } catch (err) {
    return Promise.reject(makeError('INVALID_URL', `Invalid URL: ${urlInput}`, err));
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return Promise.reject(
      makeError('INVALID_URL', `Unsupported URL scheme: ${parsed.protocol}`)
    );
  }

  const host = normalizeIPHost(parsed.hostname);
  try {
    // Node does NOT call lookup() for IP-literal hosts.
    assertAllowedIfIPLiteral(host, allowPrivate);
  } catch (err) {
    return Promise.reject(err);
  }

  const isHttps = parsed.protocol === 'https:';
  const lib = isHttps ? https : http;
  const start = performance.now();

  const reqHeaders = {
    'User-Agent': USER_AGENT,
    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'pl,en-US;q=0.9,en;q=0.8',
    'Accept-Encoding': 'gzip, deflate, br',
    Connection: 'close',
    ...headers,
  };

  const reqOptions = {
    protocol: parsed.protocol,
    hostname: host,
    port: parsed.port ? Number(parsed.port) : isHttps ? 443 : 80,
    path: (parsed.pathname || '/') + (parsed.search || ''),
    method,
    headers: reqHeaders,
    agent: false,
    lookup: safeLookup(allowPrivate),
    timeout,
  };

  if (isHttps) {
    reqOptions.rejectUnauthorized = false;
    if (net.isIP(host) === 0) {
      reqOptions.servername = host;
    }
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    let ttfb = null;
    let remoteAddress = null;
    let truncated = false;

    const done = (fn, value) => {
      if (settled) return;
      settled = true;
      fn(value);
    };

    const req = lib.request(reqOptions, (res) => {
      ttfb = Math.round(performance.now() - start);
      remoteAddress = res.socket?.remoteAddress || remoteAddress;

      const resHeaders = normalizeHeaders(res.headers);
      const effectiveMaxBody = isBinaryContentType(resHeaders['content-type'])
        ? Math.min(maxBody, 64 * 1024)
        : maxBody;
      const chunks = [];
      let received = 0;

      const finish = () => {
        const total = Math.round(performance.now() - start);
        const rawBody = Buffer.concat(chunks);
        const { buffer: body, encoding } = truncated
          ? { buffer: rawBody, encoding: String(resHeaders['content-encoding'] || 'identity').toLowerCase() }
          : decompressBody(rawBody, resHeaders['content-encoding']);
        const text = decodeText(body, resHeaders['content-type']);
        done(resolve, {
          url: parsed.href,
          status: res.statusCode || 0,
          headers: resHeaders,
          rawBody,
          body,
          text,
          encoding,
          httpVersion: res.httpVersion || '1.1',
          ttfb,
          total,
          truncated,
          remoteAddress,
        });
      };

      res.on('data', (chunk) => {
        if (settled) return;
        const remaining = effectiveMaxBody - received;
        if (chunk.length > remaining) {
          if (remaining > 0) {
            chunks.push(chunk.subarray(0, remaining));
            received += remaining;
          }
          truncated = true;
          req.destroy();
          finish();
          return;
        }
        chunks.push(chunk);
        received += chunk.length;
      });

      res.on('end', finish);
      res.on('error', (err) => {
        if (truncated) return finish();
        done(reject, err);
      });
      res.on('aborted', () => {
        if (truncated) return finish();
        done(reject, makeError('UNREACHABLE', 'Response aborted prematurely'));
      });
    });

    req.on('socket', (socket) => {
      socket.on('connect', () => {
        remoteAddress = socket.remoteAddress || remoteAddress;
      });
    });

    req.setTimeout(timeout, () => {
      const err = makeError('ETIMEDOUT', `Request timed out after ${timeout}ms`);
      req.destroy(err);
    });

    req.on('error', (err) => {
      if (truncated) return;
      if (err && err.code === 'EBLOCKED') {
        return done(reject, makeError('BLOCKED_TARGET', err.message, err));
      }
      if (err && err.code === 'ETIMEDOUT') {
        return done(reject, makeError('TIMEOUT', err.message, err));
      }
      done(reject, err);
    });

    req.end();
  });
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function storeRedirectCookies(jar, setCookieHeaders, urlObj) {
  if (!Array.isArray(setCookieHeaders) || !setCookieHeaders.length) return;
  const host = urlObj.hostname.toLowerCase();

  for (const raw of setCookieHeaders) {
    const parts = String(raw || '').split(';').map((p) => p.trim()).filter(Boolean);
    if (!parts.length) continue;
    const eq = parts[0].indexOf('=');
    if (eq <= 0) continue;
    const name = parts[0].slice(0, eq).trim();
    const value = parts[0].slice(eq + 1).trim();
    const attrs = parts.slice(1);
    const secure = attrs.some((a) => a.toLowerCase() === 'secure');
    let domain = host;
    let hostOnly = true;
    for (const a of attrs) {
      if (a.toLowerCase().startsWith('domain=')) {
        const d = a.slice(7).trim().replace(/^\./, '').toLowerCase();
        if (d && (host === d || host.endsWith('.' + d))) {
          domain = d;
          hostOnly = false;
        }
      }
    }
    jar.set(`${domain}|${name}`, { name, value, domain, hostOnly, secure });
  }
}

function buildCookieHeader(jar, urlObj) {
  if (jar.size === 0) return null;
  const host = urlObj.hostname.toLowerCase();
  const isHttps = urlObj.protocol === 'https:';
  const pairs = [];

  for (const entry of jar.values()) {
    if (entry.secure && !isHttps) continue;
    if (entry.hostOnly) {
      if (host !== entry.domain) continue;
    } else if (host !== entry.domain && !host.endsWith('.' + entry.domain)) {
      continue;
    }
    pairs.push(`${entry.name}=${entry.value}`);
  }
  return pairs.length ? pairs.join('; ') : null;
}

/**
 * Follow HTTP redirects manually (up to maxRedirects), enforcing SSRF checks on every hop
 * and carrying session cookies across same-site redirect hops.
 */
export async function fetchFollow(urlInput, opts = {}) {
  const maxRedirects = opts.maxRedirects ?? 10;
  let currentUrl = new URL(urlInput).href;
  const chain = [];
  const jar = new Map();
  const collectedCookies = [];
  const visited = new Set();

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const curObj = new URL(currentUrl);
    const cookieHeader = buildCookieHeader(jar, curObj);
    const visitKey = `${currentUrl}|${cookieHeader || ''}`;
    if (visited.has(visitKey)) {
      throw makeError('UNREACHABLE', 'Redirect loop detected');
    }
    visited.add(visitKey);

    const hopHeaders = cookieHeader
      ? { ...(opts.headers || {}), Cookie: cookieHeader }
      : opts.headers;

    const response = await request(currentUrl, { ...opts, headers: hopHeaders });
    const hopIsHttps = curObj.protocol === 'https:';
    if (response.headers['set-cookie']?.length) {
      storeRedirectCookies(jar, response.headers['set-cookie'], curObj);
      for (const raw of response.headers['set-cookie']) {
        collectedCookies.push({ raw, isHttps: hopIsHttps });
      }
    }

    const location = response.headers.location;

    if (REDIRECT_STATUSES.has(response.status) && location) {
      let nextUrl;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        chain.push({ url: currentUrl, status: response.status, location });
        return { response, chain, collectedCookies };
      }

      if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
        throw makeError(
          'INVALID_URL',
          `Redirect to unsupported scheme blocked: ${nextUrl.protocol}`
        );
      }

      chain.push({ url: currentUrl, status: response.status, location: nextUrl.href });
      if (hop === maxRedirects) {
        return { response, chain, collectedCookies };
      }
      currentUrl = nextUrl.href;
      continue;
    }

    return { response, chain, collectedCookies };
  }

  throw makeError('UNREACHABLE', 'Too many redirects');
}
