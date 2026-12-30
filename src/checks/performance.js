import { finding } from './index.js';
import { getHeadSection, getTags } from '../html.js';

export function checkPerformance(response, { chain = [], isHttps = false, tlsInfo = null }) {
  const findings = [];
  const headers = response.headers || {};

  // Response time (TTFB)
  const ms = Math.max(0, Math.round(response.ttfb || 0));
  if (ms < 600) {
    findings.push(finding('response_time', 'pass', { ms }));
  } else if (ms < 1500) {
    findings.push(finding('response_time', 'warn', { ms }));
  } else {
    findings.push(finding('response_time', 'fail', { ms }));
  }

  // Page size (decompressed HTML)
  const bytes = response.body ? response.body.length : 0;
  const kb = Math.round(bytes / 1024);
  if (bytes < 500 * 1024) {
    findings.push(finding('page_size', 'pass', { kb }));
  } else if (bytes < 2 * 1024 * 1024) {
    findings.push(finding('page_size', 'warn', { kb }));
  } else {
    findings.push(finding('page_size', 'fail', { kb }));
  }

  // Compression
  const enc = String(headers['content-encoding'] || '').toLowerCase().trim();
  const rawBytes = response.rawBody ? response.rawBody.length : bytes;
  if (enc === 'br' || enc === 'gzip' || enc === 'x-gzip' || enc === 'deflate') {
    findings.push(finding('compression', 'pass', { encoding: enc }));
  } else if (rawBytes > 1024) {
    findings.push(finding('compression', 'fail', { kb: Math.round(rawBytes / 1024) }));
  } else {
    findings.push(finding('compression', 'info'));
  }

  // HTTP/2 via ALPN
  if (!isHttps || !tlsInfo) {
    findings.push(finding('http2', 'info'));
  } else if (tlsInfo.alpn === 'h2') {
    findings.push(finding('http2', 'pass', { alpn: 'h2' }));
  } else {
    findings.push(finding('http2', 'warn', { alpn: tlsInfo.alpn || 'http/1.1' }));
  }

  // Caching headers
  const hasCaching = Boolean(
    headers['cache-control'] || headers.etag || headers['last-modified']
  );
  findings.push(finding('caching', hasCaching ? 'pass' : 'warn'));

  // Redirect chain length
  const hops = chain.length;
  findings.push(finding('redirects', hops <= 1 ? 'pass' : 'warn', { count: hops }));

  // Render-blocking scripts in <head>
  const head = getHeadSection(response.text || '');
  const headScripts = getTags(head, 'script');
  const blocking = headScripts.filter((s) => {
    if (!s.src) return false;
    const hasAsync = Object.prototype.hasOwnProperty.call(s, 'async');
    const hasDefer = Object.prototype.hasOwnProperty.call(s, 'defer');
    const isModule = (s.type || '').toLowerCase() === 'module';
    return !hasAsync && !hasDefer && !isModule;
  });
  if (blocking.length > 2) {
    findings.push(
      finding(
        'render_blocking',
        'warn',
        { count: blocking.length },
        blocking.map((s) => s.src).slice(0, 10).join('\n')
      )
    );
  } else {
    findings.push(finding('render_blocking', 'pass', { count: blocking.length }));
  }

  return findings;
}
