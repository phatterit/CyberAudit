export function parseSemver(version) {
  const m = String(version || '').match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)];
}

export function compareSemver(a, b) {
  const pa = Array.isArray(a) ? a : parseSemver(a);
  const pb = Array.isArray(b) ? b : parseSemver(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

export const VULNERABLE_LIBS = [
  {
    name: 'jquery-ui',
    displayName: 'jQuery UI',
    patterns: [
      /jquery[-._]ui[-._](\d+\.\d+(?:\.\d+)?)(?:\.custom)?(?:[.-]min)?\.js/i,
      /jquery[-._]ui@(\d+\.\d+(?:\.\d+)?)/i,
      /\/jquery[-._]ui\/(\d+\.\d+(?:\.\d+)?)\//i,
      /jquery[-._]ui(?:\.custom)?(?:\.min)?\.js\?(?:[^#]*&)?(?:ver|v)=(\d+\.\d+(?:\.\d+)?)/i,
    ],
    check: (v) => (compareSemver(v, '1.13.0') < 0 ? 'CVE-2021-41182 / CVE-2021-41183' : null),
  },
  {
    name: 'jquery',
    displayName: 'jQuery',
    patterns: [
      /(?:^|[\/_-])jquery[-._](\d+\.\d+(?:\.\d+)?)(?:[.-]min|\.slim)?\.js/i,
      /jquery@(\d+\.\d+(?:\.\d+)?)/i,
      /\/jquery\/(\d+\.\d+(?:\.\d+)?)\//i,
      /(?:^|\/)jquery(?:\.slim)?(?:\.min)?\.js\?(?:[^#]*&)?(?:ver|v)=(\d+\.\d+(?:\.\d+)?)/i,
    ],
    check: (v) => (compareSemver(v, '3.5.0') < 0 ? 'CVE-2020-11022 / CVE-2020-11023' : null),
  },
  {
    name: 'bootstrap',
    displayName: 'Bootstrap',
    patterns: [
      /bootstrap[-._](\d+\.\d+(?:\.\d+)?)(?:\.bundle)?(?:[.-]min)?\.js/i,
      /bootstrap@(\d+\.\d+(?:\.\d+)?)/i,
      /\/bootstrap\/(\d+\.\d+(?:\.\d+)?)\//i,
      /bootstrap(?:\.bundle)?(?:\.min)?\.js\?(?:[^#]*&)?(?:ver|v)=(\d+\.\d+(?:\.\d+)?)/i,
    ],
    check: (v) => {
      if (compareSemver(v, '3.4.1') < 0) return 'CVE-2019-8331';
      if (compareSemver(v, '4.0.0') >= 0 && compareSemver(v, '4.3.1') < 0) {
        return 'CVE-2019-8331';
      }
      return null;
    },
  },
  {
    name: 'angular',
    displayName: 'AngularJS',
    patterns: [
      /angular(?:js)?[-._](\d+\.\d+(?:\.\d+)?)(?:[.-]min)?\.js/i,
      /angular(?:js)?@(\d+\.\d+(?:\.\d+)?)/i,
      /\/angular(?:js|\.js)\/(\d+\.\d+(?:\.\d+)?)\//i,
      /angular(?:\.min)?\.js\?(?:[^#]*&)?(?:ver|v)=(\d+\.\d+(?:\.\d+)?)/i,
    ],
    check: (v) => {
      const parsed = parseSemver(v);
      if (parsed && parsed[0] === 1) return 'EOL / CVE-2022-25869';
      return null;
    },
  },
  {
    name: 'lodash',
    displayName: 'Lodash',
    patterns: [
      /lodash[-._](\d+\.\d+(?:\.\d+)?)(?:[.-]min)?\.js/i,
      /lodash@(\d+\.\d+(?:\.\d+)?)/i,
      /\/lodash(?:\.js)?\/(\d+\.\d+(?:\.\d+)?)\//i,
      /lodash(?:\.min)?\.js\?(?:[^#]*&)?(?:ver|v)=(\d+\.\d+(?:\.\d+)?)/i,
    ],
    check: (v) => (compareSemver(v, '4.17.21') < 0 ? 'CVE-2021-23337' : null),
  },
  {
    name: 'moment',
    displayName: 'Moment.js',
    patterns: [
      /moment(?:[-._]with-locales)?[-._](\d+\.\d+(?:\.\d+)?)(?:[.-]min)?\.js/i,
      /moment@(\d+\.\d+(?:\.\d+)?)/i,
      /\/moment(?:\.js)?\/(\d+\.\d+(?:\.\d+)?)\//i,
      /moment(?:\.min)?\.js\?(?:[^#]*&)?(?:ver|v)=(\d+\.\d+(?:\.\d+)?)/i,
    ],
    check: (v) => (compareSemver(v, '2.29.4') < 0 ? 'CVE-2022-31129' : null),
  },
  {
    name: 'dompurify',
    displayName: 'DOMPurify',
    patterns: [
      /(?:dom)?purify[-._](\d+\.\d+(?:\.\d+)?)(?:[.-]min)?\.js/i,
      /dompurify@(\d+\.\d+(?:\.\d+)?)/i,
      /\/dompurify\/(\d+\.\d+(?:\.\d+)?)\//i,
    ],
    check: (v) => (compareSemver(v, '2.4.0') < 0 ? 'CVE-2022-25897' : null),
  },
  {
    name: 'handlebars',
    displayName: 'Handlebars',
    patterns: [
      /handlebars(?:\.runtime)?[-._]v?(\d+\.\d+(?:\.\d+)?)(?:[.-]min)?\.js/i,
      /handlebars@(\d+\.\d+(?:\.\d+)?)/i,
      /\/handlebars(?:\.js)?\/(\d+\.\d+(?:\.\d+)?)\//i,
    ],
    check: (v) => (compareSemver(v, '4.7.7') < 0 ? 'CVE-2021-23369' : null),
  },
];

export function detectVulnerableLibs(scriptUrls) {
  const hits = [];
  const seen = new Set();

  for (const url of scriptUrls) {
    for (const lib of VULNERABLE_LIBS) {
      let matchedLib = false;
      for (const re of lib.patterns) {
        const m = String(url).match(re);
        if (!m) continue;
        matchedLib = true;
        const version = m[1];
        const key = `${lib.name}@${version}`;
        if (!seen.has(key)) {
          const cve = lib.check(version);
          if (cve) {
            seen.add(key);
            hits.push({ name: lib.displayName, version, cve, url });
          }
        }
        break;
      }
      // Prevent jquery-ui URL from also matching the generic jquery pattern
      if (matchedLib && lib.name === 'jquery-ui') break;
    }
  }

  return hits;
}
