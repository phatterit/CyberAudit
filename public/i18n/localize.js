import { messages } from './messages.js';

export const SUPPORTED_LANGS = ['en', 'pl'];

export function normalizeLang(lang) {
  const s = String(lang || '').toLowerCase().trim();
  if (s.startsWith('pl')) return 'pl';
  if (s.startsWith('en')) return 'en';
  return 'en';
}

function getByPath(obj, path) {
  const parts = String(path).split('.');
  let cur = obj;
  for (const part of parts) {
    if (cur == null || typeof cur !== 'object') return undefined;
    cur = cur[part];
  }
  return cur;
}

export function formatTemplate(template, params = {}) {
  return String(template).replace(/\{(\w+)\}/g, (match, key) => {
    if (params && Object.prototype.hasOwnProperty.call(params, key) && params[key] !== undefined && params[key] !== null) {
      return String(params[key]);
    }
    return match;
  });
}

export function t(lang, key, params = {}) {
  const l = normalizeLang(lang);
  const val = getByPath(messages[l], key) ?? getByPath(messages.en, key);
  if (typeof val !== 'string') return key;
  return formatTemplate(val, params);
}

export function localizeFinding(finding, lang = 'en') {
  const l = normalizeLang(lang);
  const dict = messages[l].checks[finding.id] || messages.en.checks[finding.id];
  if (!dict) {
    return {
      ...finding,
      title: finding.id,
      message: finding.status === 'error' ? formatTemplate(messages[l].ui.checkError, finding.params) : finding.status,
      recommendation: null,
    };
  }

  let template;
  if (finding.status === 'pass') template = dict.pass;
  else if (finding.status === 'fail') template = dict.fail;
  else if (finding.status === 'warn') template = dict.warn ?? dict.fail;
  else if (finding.status === 'info') template = dict.info ?? dict.pass;
  else if (finding.status === 'error') template = messages[l].ui.checkError;
  else template = dict.pass;

  const recommendation =
    finding.status === 'warn' || finding.status === 'fail' ? dict.fix : null;

  return {
    ...finding,
    title: dict.title,
    message: formatTemplate(template, finding.params || {}),
    recommendation,
  };
}

export function localizeReport(report, lang = 'en') {
  const l = normalizeLang(lang);
  return {
    ...report,
    lang: l,
    findings: (report.findings || []).map((f) => localizeFinding(f, l)),
  };
}

export function localizeError(code, lang = 'en', fallbackMessage = null) {
  const l = normalizeLang(lang);
  const msg = messages[l].ui.errors[code] || fallbackMessage || messages[l].ui.errors.INTERNAL;
  return { code, message: msg };
}
