export function stripComments(html) {
  return String(html || '').replace(/<!--[\s\S]*?-->/g, '');
}

export function stripScriptsAndStyles(html) {
  return String(html || '')
    .replace(/<script\b(?:[^>"']|"[^"]*"|'[^']*')*>[\s\S]*?<\/script\s*>/gi, '')
    .replace(/<style\b(?:[^>"']|"[^"]*"|'[^']*')*>[\s\S]*?<\/style\s*>/gi, '');
}

const ENTITY_MAP = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
};

export function decodeEntities(str) {
  return String(str || '').replace(
    /&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g,
    (match, entity) => {
      if (entity[0] === '#') {
        const isHex = entity[1] === 'x' || entity[1] === 'X';
        const code = parseInt(isHex ? entity.slice(2) : entity.slice(1), isHex ? 16 : 10);
        if (!Number.isNaN(code) && code >= 0 && code <= 0x10ffff) {
          try {
            return String.fromCodePoint(code);
          } catch {
            return match;
          }
        }
        return match;
      }
      const lower = entity.toLowerCase();
      return Object.prototype.hasOwnProperty.call(ENTITY_MAP, lower) ? ENTITY_MAP[lower] : match;
    }
  );
}

function parseAttributes(attrString) {
  const attrs = {};
  if (!attrString) return attrs;
  const re = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(attrString)) !== null) {
    const key = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? '';
    const hasValue = m[2] !== undefined || m[3] !== undefined || m[4] !== undefined;
    attrs[key] = hasValue ? decodeEntities(val) : '';
  }
  return attrs;
}

export function getTags(html, tagName) {
  const lowerTag = String(tagName || '').toLowerCase();
  let clean = stripComments(html);
  if (lowerTag !== 'script' && lowerTag !== 'style') {
    clean = stripScriptsAndStyles(clean);
  }
  const re = new RegExp(
    `<${tagName}\\b((?:[^>"']|"[^"]*"|'[^']*')*?)(?:\\/?>)`,
    'gi'
  );
  const results = [];
  let m;
  while ((m = re.exec(clean)) !== null) {
    results.push(parseAttributes(m[1]));
  }
  return results;
}

export function countTags(html, tagName) {
  return getTags(html, tagName).length;
}

export function getTitle(html) {
  const clean = stripScriptsAndStyles(stripComments(html));
  const m = clean.match(/<title\b(?:[^>"']|"[^"]*"|'[^']*')*>([\s\S]*?)<\/title\s*>/i);
  if (!m) return null;
  const text = decodeEntities(m[1].replace(/<[^>]+>/g, '')).replace(/\s+/g, ' ').trim();
  return text || null;
}

export function getMeta(html, nameOrProperty) {
  const target = String(nameOrProperty || '').toLowerCase();
  const metas = getTags(html, 'meta');
  for (const attrs of metas) {
    const key = (attrs.name || attrs.property || attrs['http-equiv'] || '').toLowerCase();
    if (key === target && Object.prototype.hasOwnProperty.call(attrs, 'content')) {
      return attrs.content.trim();
    }
  }
  return null;
}

export function getHtmlLang(html) {
  const tags = getTags(html, 'html');
  if (!tags.length) return null;
  const lang = tags[0].lang || tags[0]['xml:lang'] || '';
  return lang.trim() || null;
}

export function hasDoctype(html) {
  const trimmed = stripComments(String(html || '').replace(/^\uFEFF/, '')).trimStart();
  return /^<!doctype\s+html\b[^>]*>/i.test(trimmed);
}

export function getHeadSection(html) {
  const clean = stripComments(html);
  const endIdx = clean.search(/<\/head\s*>/i);
  if (endIdx !== -1) {
    return clean.slice(0, endIdx);
  }
  const bodyIdx = clean.search(/<body\b/i);
  if (bodyIdx !== -1) {
    return clean.slice(0, bodyIdx);
  }
  return '';
}

export function hasJsonLd(html) {
  const scripts = getTags(html, 'script');
  return scripts.some((s) => (s.type || '').toLowerCase().includes('application/ld+json'));
}
