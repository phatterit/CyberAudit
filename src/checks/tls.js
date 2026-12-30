import tls from 'node:tls';
import net from 'node:net';
import { finding } from './index.js';
import {
  assertAllowedIfIPLiteral,
  normalizeIPHost,
  safeLookup,
} from '../net-guard.js';

function formatIssuer(issuer) {
  if (!issuer || typeof issuer !== 'object') return 'Unknown';
  const parts = [];
  if (issuer.O) parts.push(Array.isArray(issuer.O) ? issuer.O[0] : issuer.O);
  if (issuer.CN) parts.push(Array.isArray(issuer.CN) ? issuer.CN[0] : issuer.CN);
  return parts.join(' / ') || 'Unknown';
}

function formatSubject(subject) {
  if (!subject || typeof subject !== 'object') return '';
  const cn = subject.CN;
  return Array.isArray(cn) ? cn[0] : cn || '';
}

export async function inspectTls(urlObj, { allowPrivate = false, timeout = 8000 } = {}) {
  const host = normalizeIPHost(urlObj.hostname);
  const port = urlObj.port ? Number(urlObj.port) : 443;
  assertAllowedIfIPLiteral(host, allowPrivate);

  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (fn, val) => {
      if (settled) return;
      settled = true;
      fn(val);
    };

    const opts = {
      host,
      port,
      rejectUnauthorized: false,
      ALPNProtocols: ['h2', 'http/1.1'],
      lookup: safeLookup(allowPrivate),
    };
    if (net.isIP(host) === 0) {
      opts.servername = host;
    }

    const socket = tls.connect(opts, () => {
      const cert = socket.getPeerCertificate(false) || {};
      const protocol = socket.getProtocol() || null;
      const alpn = socket.alpnProtocol || null;
      let authorized = Boolean(socket.authorized);
      let authorizationError = socket.authorizationError ? String(socket.authorizationError) : null;

      if (net.isIP(host) === 0 && cert && Object.keys(cert).length > 0) {
        const identityErr = tls.checkServerIdentity(host, cert);
        if (identityErr) {
          authorized = false;
          authorizationError = identityErr.code || identityErr.message;
        }
      }

      const remoteAddress = socket.remoteAddress || null;
      socket.end();

      let validTo = null;
      let daysLeft = null;
      if (cert.valid_to) {
        const expMs = Date.parse(cert.valid_to);
        if (!Number.isNaN(expMs)) {
          validTo = new Date(expMs).toISOString().slice(0, 10);
          daysLeft = Math.floor((expMs - Date.now()) / (1000 * 60 * 60 * 24));
        }
      }

      done(resolve, {
        authorized,
        authorizationError,
        protocol,
        alpn,
        issuer: formatIssuer(cert.issuer),
        subject: formatSubject(cert.subject),
        validTo,
        daysLeft,
        remoteAddress,
      });
    });

    socket.setTimeout(timeout, () => {
      socket.destroy();
      done(reject, new Error('TLS handshake timeout'));
    });

    socket.on('error', (err) => {
      socket.destroy();
      done(reject, err);
    });
  });
}

export async function probeLegacyTls(urlObj, { allowPrivate = false, timeout = 5000 } = {}) {
  const host = normalizeIPHost(urlObj.hostname);
  const port = urlObj.port ? Number(urlObj.port) : 443;
  try {
    assertAllowedIfIPLiteral(host, allowPrivate);
  } catch {
    return false;
  }

  return new Promise((resolve) => {
    let settled = false;
    const done = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };

    const opts = {
      host,
      port,
      minVersion: 'TLSv1',
      maxVersion: 'TLSv1.1',
      ciphers: 'DEFAULT:@SECLEVEL=0',
      rejectUnauthorized: false,
      lookup: safeLookup(allowPrivate),
    };
    if (net.isIP(host) === 0) {
      opts.servername = host;
    }

    let socket;
    try {
      socket = tls.connect(opts, () => {
        const proto = socket.getProtocol();
        socket.end();
        done(proto === 'TLSv1' || proto === 'TLSv1.1');
      });
    } catch {
      return done(false);
    }

    socket.setTimeout(timeout, () => {
      socket.destroy();
      done(false);
    });

    socket.on('error', () => {
      socket.destroy();
      done(false);
    });
  });
}

export function buildTlsFindings({ isHttps, tlsInfo, legacySupported }) {
  const results = [];

  if (!isHttps || !tlsInfo) {
    results.push(finding('tls_cert_valid', 'info'));
    results.push(finding('tls_cert_expiry', 'info'));
    results.push(finding('tls_protocol', 'info'));
    results.push(finding('tls_legacy', 'info'));
    return results;
  }

  const certParams = {
    issuer: tlsInfo.issuer || 'Unknown',
    subject: tlsInfo.subject || '',
    validTo: tlsInfo.validTo || 'N/A',
  };

  if (tlsInfo.authorized) {
    results.push(finding('tls_cert_valid', 'pass', certParams));
  } else {
    results.push(
      finding('tls_cert_valid', 'fail', {
        ...certParams,
        error: tlsInfo.authorizationError || 'UNTRUSTED',
      })
    );
  }

  if (tlsInfo.daysLeft === null || tlsInfo.daysLeft === undefined) {
    results.push(finding('tls_cert_expiry', 'info'));
  } else if (tlsInfo.daysLeft < 14) {
    results.push(
      finding('tls_cert_expiry', 'fail', {
        days: tlsInfo.daysLeft,
        validTo: tlsInfo.validTo,
      })
    );
  } else if (tlsInfo.daysLeft < 30) {
    results.push(
      finding('tls_cert_expiry', 'warn', {
        days: tlsInfo.daysLeft,
        validTo: tlsInfo.validTo,
      })
    );
  } else {
    results.push(
      finding('tls_cert_expiry', 'pass', {
        days: tlsInfo.daysLeft,
        validTo: tlsInfo.validTo,
      })
    );
  }

  const proto = tlsInfo.protocol || 'unknown';
  if (proto === 'TLSv1.3' || proto === 'TLSv1.2') {
    results.push(finding('tls_protocol', 'pass', { protocol: proto }));
  } else {
    results.push(finding('tls_protocol', 'fail', { protocol: proto }));
  }

  if (legacySupported) {
    results.push(finding('tls_legacy', 'fail'));
  } else {
    results.push(finding('tls_legacy', 'pass'));
  }

  return results;
}
