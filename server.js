import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import zlib from 'node:zlib';
import { promisify } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { scan, TOOL_VERSION } from './src/scanner.js';
import { localizeError, localizeReport, normalizeLang } from './public/i18n/localize.js';

const gzipAsync = promisify(zlib.gzip);
const brotliAsync = promisify(zlib.brotliCompress);

const COMPRESSIBLE_EXTS = new Set([
  '.html',
  '.css',
  '.js',
  '.mjs',
  '.svg',
  '.json',
  '.txt',
  '.xml',
]);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
};

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

const DEFAULT_RATE_WINDOW_MS = 10 * 60 * 1000;
const DEFAULT_RATE_MAX_REQUESTS = 20;
const DEFAULT_MAX_CONCURRENT_SCANS = 3;
const MAX_POST_BODY = 10 * 1024;
const HSTS_VALUE = 'max-age=31536000; includeSubDomains';

function getClientIp(req, trustProxy) {
  if (trustProxy) {
    const cfIp = req.headers['cf-connecting-ip'];
    if (typeof cfIp === 'string' && cfIp.trim()) return cfIp.trim();

    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      const first = xff.split(',')[0].trim();
      if (first) return first;
    }

    const xRealIp = req.headers['x-real-ip'];
    if (typeof xRealIp === 'string' && xRealIp.trim()) return xRealIp.trim();
  }
  return req.socket?.remoteAddress || 'unknown';
}

function applySecurityHeaders(res, { isApi = false, publicHsts = false } = {}) {
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    res.setHeader(k, v);
  }
  if (publicHsts) {
    res.setHeader('Strict-Transport-Security', HSTS_VALUE);
  }
  if (isApi) {
    res.setHeader('Cache-Control', 'no-store');
  }
}

function sendJson(res, status, payload, { publicHsts = false } = {}) {
  applySecurityHeaders(res, { isApi: true, publicHsts });
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_POST_BODY) {
        req.destroy();
        const err = new Error('Body too large');
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? JSON.parse(text) : {});
      } catch {
        const err = new Error('Invalid JSON');
        err.code = 'INVALID_URL';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function errorStatusCode(code) {
  switch (code) {
    case 'INVALID_URL':
    case 'BLOCKED_TARGET':
      return 400;
    case 'UNREACHABLE':
    case 'DNS_FAILED':
      return 502;
    case 'TIMEOUT':
      return 504;
    case 'RATE_LIMITED':
    case 'BUSY':
      return 429;
    case 'PAYLOAD_TOO_LARGE':
      return 413;
    default:
      return 500;
  }
}

export function createServer(opts = {}) {
  const allowPrivate = opts.allowPrivate ?? process.env.ALLOW_PRIVATE === '1';
  const trustProxy = opts.trustProxy ?? process.env.TRUST_PROXY === '1';
  const publicHsts = opts.publicHsts ?? process.env.PUBLIC_HSTS === '1';

  const envRateMax = Number(process.env.RATE_LIMIT_MAX);
  const rateLimitMax =
    opts.rateLimitMax ??
    (Number.isFinite(envRateMax) && envRateMax > 0 ? envRateMax : DEFAULT_RATE_MAX_REQUESTS);

  const envRateWinMin = Number(process.env.RATE_LIMIT_WINDOW_MIN);
  const rateLimitWindowMs =
    opts.rateLimitWindowMs ??
    (Number.isFinite(envRateWinMin) && envRateWinMin > 0
      ? envRateWinMin * 60 * 1000
      : DEFAULT_RATE_WINDOW_MS);

  const envMaxConc = Number(process.env.MAX_CONCURRENT);
  const maxConcurrent =
    opts.maxConcurrent ??
    (Number.isFinite(envMaxConc) && envMaxConc > 0
      ? envMaxConc
      : DEFAULT_MAX_CONCURRENT_SCANS);

  const rateBuckets = new Map();
  let activeScans = 0;

  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [ip, entry] of rateBuckets) {
      if (now >= entry.resetAt) rateBuckets.delete(ip);
    }
  }, 60_000);
  if (cleanupTimer.unref) cleanupTimer.unref();

  function checkRateLimit(ip) {
    const now = Date.now();
    const entry = rateBuckets.get(ip);
    if (!entry || now >= entry.resetAt) {
      rateBuckets.set(ip, { count: 1, resetAt: now + rateLimitWindowMs });
      return true;
    }
    if (entry.count >= rateLimitMax) {
      return false;
    }
    entry.count++;
    return true;
  }

  async function handleScan(req, res, params) {
    const lang = normalizeLang(params.lang);
    const clientIp = getClientIp(req, trustProxy);

    if (!checkRateLimit(clientIp)) {
      return sendJson(res, 429, { error: localizeError('RATE_LIMITED', lang) }, { publicHsts });
    }

    if (activeScans >= maxConcurrent) {
      return sendJson(res, 429, { error: localizeError('BUSY', lang) }, { publicHsts });
    }

    if (!params.url || typeof params.url !== 'string' || !params.url.trim()) {
      return sendJson(res, 400, { error: localizeError('INVALID_URL', lang) }, { publicHsts });
    }

    const probes =
      params.probes === false || params.probes === '0' || params.probes === 'false'
        ? false
        : true;

    activeScans++;
    try {
      const report = await scan(params.url, { allowPrivate, probes });
      return sendJson(res, 200, localizeReport(report, lang), { publicHsts });
    } catch (err) {
      const code = err?.code || 'INTERNAL';
      const status = errorStatusCode(code);
      return sendJson(res, status, { error: localizeError(code, lang, err?.message) }, { publicHsts });
    } finally {
      activeScans--;
    }
  }

  async function handleStatic(req, res, rawPathname) {
    applySecurityHeaders(res, { isApi: false, publicHsts });
    let decoded;
    try {
      decoded = decodeURIComponent(rawPathname);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad Request');
      return;
    }

    // Reject null bytes immediately.
    if (decoded.includes('\0')) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }

    const rel = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
    const resolved = path.resolve(PUBLIC_DIR, rel);

    if (resolved !== PUBLIC_DIR && !resolved.startsWith(PUBLIC_DIR + path.sep)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }

    try {
      const stat = await fs.stat(resolved);
      if (!stat.isFile()) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not Found');
        return;
      }
      const ext = path.extname(resolved).toLowerCase();
      const mime = MIME_TYPES[ext] || 'application/octet-stream';
      const data = await fs.readFile(resolved);
      const outHeaders = {
        'Content-Type': mime,
        'Cache-Control': 'public, max-age=300',
        Vary: 'Accept-Encoding',
      };

      let body = data;
      const acceptEnc = String(req.headers['accept-encoding'] || '').toLowerCase();
      if (COMPRESSIBLE_EXTS.has(ext) && data.length >= 1024) {
        if (/\bbr\b/.test(acceptEnc)) {
          body = await brotliAsync(data, {
            params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 },
          });
          outHeaders['Content-Encoding'] = 'br';
        } else if (/\bgzip\b/.test(acceptEnc)) {
          body = await gzipAsync(data);
          outHeaders['Content-Encoding'] = 'gzip';
        }
      }

      res.writeHead(200, outHeaders);
      if (req.method === 'HEAD') {
        res.end();
      } else {
        res.end(body);
      }
    } catch {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
    }
  }

  const server = http.createServer(async (req, res) => {
    let urlObj;
    try {
      urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    } catch {
      return sendJson(res, 400, { error: localizeError('INVALID_URL', 'en') }, { publicHsts });
    }

    if (urlObj.pathname === '/api/health' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, version: TOOL_VERSION }, { publicHsts });
    }

    if (urlObj.pathname === '/api/scan') {
      if (req.method === 'GET') {
        return handleScan(req, res, {
          url: urlObj.searchParams.get('url') || '',
          lang: urlObj.searchParams.get('lang') || 'en',
          probes: urlObj.searchParams.get('probes'),
        });
      }
      if (req.method === 'POST') {
        try {
          const body = await readJsonBody(req);
          return handleScan(req, res, {
            url: body?.url || '',
            lang: body?.lang || 'en',
            probes: body?.probes,
          });
        } catch (err) {
          const code = err?.code || 'INVALID_URL';
          return sendJson(res, errorStatusCode(code), { error: localizeError(code, 'en') }, { publicHsts });
        }
      }
      return sendJson(res, 405, { error: { code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed' } }, { publicHsts });
    }

    if (req.method === 'GET' || req.method === 'HEAD') {
      return handleStatic(req, res, urlObj.pathname);
    }

    applySecurityHeaders(res, { isApi: false, publicHsts });
    res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Method Not Allowed');
  });

  server.on('close', () => clearInterval(cleanupTimer));
  return server;
}

// Start listening only when executed directly.
const isDirectRun =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectRun) {
  const PORT = Number(process.env.PORT || 3000);
  const HOST = process.env.HOST || '127.0.0.1';
  const trustProxy = process.env.TRUST_PROXY === '1';
  if (process.env.ALLOW_PRIVATE === '1') {
    console.warn('WARNING: ALLOW_PRIVATE=1 is enabled. Never use this on a public deployment!');
  }
  const server = createServer();
  server.listen(PORT, HOST, () => {
    console.log(`CyberAudit running at http://${HOST}:${PORT} (trustProxy=${trustProxy})`);
  });
}
