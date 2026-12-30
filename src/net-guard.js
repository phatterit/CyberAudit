import dns from 'node:dns';
import net from 'node:net';

/**
 * Strip brackets around IPv6 literals like "[::1]" -> "::1".
 * Also strips IPv6 zone IDs like "fe80::1%eth0" -> "fe80::1".
 */
export function normalizeIPHost(host) {
  let h = String(host || '').trim();
  if (h.startsWith('[') && h.endsWith(']')) {
    h = h.slice(1, -1);
  }
  const zoneIdx = h.indexOf('%');
  if (zoneIdx !== -1 && h.includes(':')) {
    h = h.slice(0, zoneIdx);
  }
  return h;
}

function parseIPv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => {
    if (!/^\d+$/.test(p)) return NaN;
    return Number(p);
  });
  if (nums.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return nums;
}

function isPrivateIPv4(nums) {
  const [a, b, c] = nums;
  if (a === 0) return true;                          // 0.0.0.0/8
  if (a === 10) return true;                         // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true;                        // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true;           // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true;  // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true;  // 192.0.0.0/24
  if (a === 192 && b === 168) return true;           // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a >= 224) return true;                         // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved
  return false;
}

function expandIPv6(ip) {
  let addr = ip.toLowerCase();
  // Handle IPv4-mapped trailing dotted quad, e.g. ::ffff:127.0.0.1
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.includes('.')) {
    const v4Part = addr.slice(lastColon + 1);
    const v4 = parseIPv4(v4Part);
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    addr = addr.slice(0, lastColon + 1) + hi + ':' + lo;
  }

  const halves = addr.split('::');
  if (halves.length > 2) return null;

  let groups;
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = addr.split(':');
    if (groups.length !== 8) return null;
  }

  const values = groups.map((g) => {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return NaN;
    return parseInt(g, 16);
  });
  if (values.some((v) => Number.isNaN(v))) return null;
  return values;
}

/**
 * Returns true if the given IPv4 or IPv6 address belongs to a private,
 * loopback, link-local, multicast, reserved, or IPv4-mapped private range.
 */
export function isPrivateIP(rawIp) {
  const ip = normalizeIPHost(rawIp);
  const family = net.isIP(ip);
  if (family === 4) {
    const nums = parseIPv4(ip);
    return nums ? isPrivateIPv4(nums) : true;
  }
  if (family === 6) {
    const groups = expandIPv6(ip);
    if (!groups) return true;

    const allZero = groups.every((g) => g === 0);
    if (allZero) return true; // ::

    const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
    if (isLoopback) return true; // ::1

    // IPv4-mapped ::ffff:a.b.c.d
    const isV4Mapped =
      groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff;
    if (isV4Mapped) {
      const nums = [
        (groups[6] >> 8) & 0xff,
        groups[6] & 0xff,
        (groups[7] >> 8) & 0xff,
        groups[7] & 0xff,
      ];
      return isPrivateIPv4(nums);
    }

    // fc00::/7 Unique Local Address
    if ((groups[0] & 0xfe00) === 0xfc00) return true;
    // fe80::/10 Link-Local
    if ((groups[0] & 0xffc0) === 0xfe80) return true;
    // ff00::/8 Multicast
    if ((groups[0] & 0xff00) === 0xff00) return true;

    return false;
  }
  return true;
}

function makeBlockedError(address) {
  const err = new Error(`Blocked private address: ${address}`);
  err.code = 'EBLOCKED';
  return err;
}

export function makeError(code, message, cause) {
  const err = new Error(message);
  err.code = code;
  if (cause) err.cause = cause;
  return err;
}

/**
 * Check an IP literal synchronously. Throws BLOCKED_TARGET if private and disallowed.
 */
export function assertAllowedIfIPLiteral(hostname, allowPrivate = false) {
  const ip = normalizeIPHost(hostname);
  if (net.isIP(ip) !== 0 && !allowPrivate && isPrivateIP(ip)) {
    throw makeError('BLOCKED_TARGET', `Target IP address is private or restricted: ${ip}`);
  }
}

/**
 * Returns a dns.lookup-compatible function that rejects private/reserved IPs
 * unless allowPrivate is true.
 */
export function safeLookup(allowPrivate = false) {
  return function guardedLookup(hostname, options, callback) {
    let opts = options;
    let cb = callback;
    if (typeof options === 'function') {
      cb = options;
      opts = {};
    } else if (typeof options === 'number') {
      opts = { family: options };
    } else if (!options) {
      opts = {};
    }

    const cleanHost = normalizeIPHost(hostname);
    if (net.isIP(cleanHost) !== 0) {
      if (!allowPrivate && isPrivateIP(cleanHost)) {
        queueMicrotask(() => cb(makeBlockedError(cleanHost)));
        return;
      }
      const family = net.isIP(cleanHost);
      if (opts.all) {
        queueMicrotask(() => cb(null, [{ address: cleanHost, family }]));
      } else {
        queueMicrotask(() => cb(null, cleanHost, family));
      }
      return;
    }

    dns.lookup(cleanHost, opts, (err, addressOrList, family) => {
      if (err) return cb(err);
      if (opts.all && Array.isArray(addressOrList)) {
        if (!allowPrivate) {
          for (const entry of addressOrList) {
            if (isPrivateIP(entry.address)) {
              return cb(makeBlockedError(entry.address));
            }
          }
        }
        return cb(null, addressOrList);
      }
      if (!allowPrivate && isPrivateIP(addressOrList)) {
        return cb(makeBlockedError(addressOrList));
      }
      return cb(null, addressOrList, family);
    });
  };
}

/**
 * Resolve hostname and verify none of its addresses are private/reserved.
 */
export async function assertPublicHost(hostname, allowPrivate = false) {
  const cleanHost = normalizeIPHost(hostname);
  if (net.isIP(cleanHost) !== 0) {
    if (!allowPrivate && isPrivateIP(cleanHost)) {
      throw makeError('BLOCKED_TARGET', `Target IP address is private or restricted: ${cleanHost}`);
    }
    return [cleanHost];
  }

  let results;
  try {
    results = await dns.promises.lookup(cleanHost, { all: true, verbatim: true });
  } catch (err) {
    throw makeError('DNS_FAILED', `Could not resolve hostname: ${cleanHost}`, err);
  }

  if (!results || results.length === 0) {
    throw makeError('DNS_FAILED', `No DNS records found for hostname: ${cleanHost}`);
  }

  if (!allowPrivate) {
    for (const entry of results) {
      if (isPrivateIP(entry.address)) {
        throw makeError(
          'BLOCKED_TARGET',
          `Hostname ${cleanHost} resolves to a private or restricted IP address: ${entry.address}`
        );
      }
    }
  }

  return results.map((r) => r.address);
}
