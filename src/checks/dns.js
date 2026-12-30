import dns from 'node:dns';
import net from 'node:net';
import { finding } from './index.js';
import { normalizeIPHost } from '../net-guard.js';

const MULTI_PART_TLDS = new Set([
  // Poland functional & regional SLDs
  'com.pl', 'net.pl', 'org.pl', 'edu.pl', 'gov.pl', 'info.pl', 'biz.pl', 'mil.pl',
  'aid.pl', 'agro.pl', 'atm.pl', 'auto.pl', 'gmina.pl', 'gsm.pl', 'mail.pl',
  'media.pl', 'miasto.pl', 'nieruchomosci.pl', 'nom.pl', 'pc.pl', 'powiat.pl',
  'priv.pl', 'realestate.pl', 'rel.pl', 'sex.pl', 'shop.pl', 'sklep.pl', 'sos.pl',
  'szkola.pl', 'targi.pl', 'tm.pl', 'tourism.pl', 'travel.pl', 'turystyka.pl',
  'waw.pl', 'krakow.pl', 'poznan.pl', 'wroclaw.pl', 'gdansk.pl', 'gda.pl',
  'lodz.pl', 'katowice.pl', 'lublin.pl', 'bialystok.pl', 'szczecin.pl',
  'olsztyn.pl', 'opole.pl', 'rzeszow.pl', 'torun.pl', 'bydgoszcz.pl',
  'kielce.pl', 'radom.pl', 'czest.pl', 'slask.pl', 'mazowsze.pl',
  'malopolska.pl', 'pomorze.pl', 'wielkopolska.pl',
  // Common international SLDs
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.nz', 'org.nz', 'govt.nz',
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp',
  'com.br', 'org.br', 'gov.br',
  'co.za', 'org.za', 'co.in', 'org.in', 'com.ua', 'co.il', 'com.tr', 'com.mx',
]);

export function getRegistrableDomain(hostname) {
  const clean = String(hostname || '').toLowerCase().replace(/\.+$/, '');
  const labels = clean.split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');

  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo)) {
    return labels.length >= 3 ? labels.slice(-3).join('.') : clean;
  }
  return labels.slice(-2).join('.');
}

export function getDomainHierarchy(hostname) {
  const clean = String(hostname || '').toLowerCase().replace(/\.+$/, '');
  const org = getRegistrableDomain(clean);
  if (clean === org) return [org];

  const labels = clean.split('.').filter(Boolean);
  const orgLabels = org.split('.').length;
  const chain = [];
  for (let i = 0; i <= labels.length - orgLabels; i++) {
    chain.push(labels.slice(i).join('.'));
  }
  return chain;
}

async function safeResolveTxt(domain) {
  try {
    const records = await dns.promises.resolveTxt(domain);
    return records.map((chunks) => chunks.join(''));
  } catch (err) {
    if (
      err.code === 'ENODATA' ||
      err.code === 'ENOTFOUND' ||
      err.code === 'SERVFAIL' ||
      err.code === 'EBADNAME'
    ) {
      return [];
    }
    return null;
  }
}

async function resolveSpf(hostNoWww, orgDomain) {
  const primary = await safeResolveTxt(hostNoWww);
  if (primary === null && hostNoWww === orgDomain) {
    return { txts: null, domain: orgDomain };
  }
  const primarySpf = (primary || []).find((t) => /^v=spf1\b/i.test(t.trim()));
  if (primarySpf || hostNoWww === orgDomain) {
    return { txts: primary, spf: primarySpf || null, domain: hostNoWww };
  }
  const fallback = await safeResolveTxt(orgDomain);
  const fallbackSpf = (fallback || []).find((t) => /^v=spf1\b/i.test(t.trim()));
  return { txts: fallback, spf: fallbackSpf || null, domain: orgDomain };
}

async function resolveDmarc(hostNoWww, orgDomain) {
  const primary = await safeResolveTxt(`_dmarc.${hostNoWww}`);
  const primaryRec = (primary || []).find((t) => /^v=DMARC1\b/i.test(t.trim()));
  if (primaryRec) {
    return { dmarc: primaryRec, domain: hostNoWww, isOrgFallback: false, failed: false };
  }
  if (hostNoWww === orgDomain) {
    return { dmarc: null, domain: orgDomain, isOrgFallback: false, failed: primary === null };
  }
  const fallback = await safeResolveTxt(`_dmarc.${orgDomain}`);
  const fallbackRec = (fallback || []).find((t) => /^v=DMARC1\b/i.test(t.trim()));
  return {
    dmarc: fallbackRec || null,
    domain: orgDomain,
    isOrgFallback: true,
    failed: primary === null && fallback === null,
  };
}

async function resolveCaaTree(hierarchy) {
  for (const domain of hierarchy) {
    try {
      const records = await dns.promises.resolveCaa(domain);
      if (Array.isArray(records) && records.length > 0) {
        return { records, domain };
      }
    } catch {
      // Continue climbing up the DNS hierarchy per RFC 8659 §3.
    }
  }
  return { records: [], domain: hierarchy[hierarchy.length - 1] };
}

export async function checkDns(hostname) {
  const cleanHost = normalizeIPHost(hostname).toLowerCase();
  if (net.isIP(cleanHost) !== 0) {
    return [
      finding('dns_spf', 'info'),
      finding('dns_dmarc', 'info'),
      finding('dns_caa', 'info'),
      finding('ipv6', 'info'),
    ];
  }

  const hostNoWww = cleanHost.replace(/^www\./i, '');
  const orgDomain = getRegistrableDomain(hostNoWww);
  const hierarchy = getDomainHierarchy(cleanHost);

  const [spfRes, dmarcRes, caaRes, aaaaRes] = await Promise.allSettled([
    resolveSpf(hostNoWww, orgDomain),
    resolveDmarc(hostNoWww, orgDomain),
    resolveCaaTree(hierarchy),
    dns.promises.resolve6(cleanHost),
  ]);

  const findings = [];

  // SPF
  if (spfRes.status !== 'fulfilled' || spfRes.value.txts === null) {
    findings.push(finding('dns_spf', 'info'));
  } else {
    const { spf, domain } = spfRes.value;
    if (!spf) {
      findings.push(finding('dns_spf', 'warn', { domain }));
    } else if (/(^|\s)\+all(\s|$)/i.test(spf)) {
      findings.push(finding('dns_spf', 'fail', { domain }, spf));
    } else if (/(^|\s)\?all(\s|$)/i.test(spf)) {
      findings.push(finding('dns_spf', 'warn', { domain }, spf));
    } else {
      findings.push(finding('dns_spf', 'pass', { domain }, spf));
    }
  }

  // DMARC (RFC 7489 organizational domain fallback)
  if (dmarcRes.status !== 'fulfilled' || dmarcRes.value.failed) {
    findings.push(finding('dns_dmarc', 'info'));
  } else {
    const { dmarc, domain, isOrgFallback } = dmarcRes.value;
    if (!dmarc) {
      findings.push(finding('dns_dmarc', 'warn', { domain }));
    } else {
      const spMatch = dmarc.match(/\bsp\s*=\s*([a-z]+)/i);
      const pMatch = dmarc.match(/\bp\s*=\s*([a-z]+)/i);
      const effectivePolicy = (
        isOrgFallback && spMatch ? spMatch[1] : pMatch ? pMatch[1] : 'none'
      ).toLowerCase();

      if (effectivePolicy === 'none') {
        findings.push(finding('dns_dmarc', 'warn', { domain, policy: 'none' }, dmarc));
      } else {
        findings.push(
          finding('dns_dmarc', 'pass', { domain, policy: effectivePolicy }, dmarc)
        );
      }
    }
  }

  // CAA (RFC 8659 tree walk)
  if (caaRes.status === 'fulfilled' && caaRes.value.records.length > 0) {
    findings.push(finding('dns_caa', 'pass', { count: caaRes.value.records.length }));
  } else {
    findings.push(finding('dns_caa', 'warn', { domain: orgDomain }));
  }

  // IPv6 (info-only)
  if (aaaaRes.status === 'fulfilled' && Array.isArray(aaaaRes.value) && aaaaRes.value.length > 0) {
    findings.push(finding('ipv6', 'pass', { address: aaaaRes.value[0] }));
  } else {
    findings.push(finding('ipv6', 'info'));
  }

  return findings;
}
