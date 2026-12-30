import { messages } from './i18n/messages.js';
import { localizeReport, normalizeLang, t } from './i18n/localize.js';

const STORAGE_LANG = 'cyberaudit.lang';
const STORAGE_HISTORY = 'cyberaudit.history';
const MAX_HISTORY = 10;
const HISTORY_TTL_MS = 30 * 60 * 1000;
const MAX_PRIORITY_ITEMS = 6;

const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const STATUS_RANK = {
  fail: 3,
  error: 3,
  warn: 2,
  pass: 1,
  info: 0,
};

const state = {
  lang: detectInitialLang(),
  report: null,
  filter: 'all',
  loading: false,
  progressTimer: null,
  progressIndex: 0,
  printSnapshot: null,
};

const els = {
  langEn: document.getElementById('langEn'),
  langPl: document.getElementById('langPl'),
  scanForm: document.getElementById('scanForm'),
  targetInput: document.getElementById('targetInput'),
  probesCheckbox: document.getElementById('probesCheckbox'),
  scanBtn: document.getElementById('scanBtn'),
  loadingBox: document.getElementById('loadingBox'),
  loadingText: document.getElementById('loadingText'),
  errorBox: document.getElementById('errorBox'),
  resultsSection: document.getElementById('resultsSection'),
  printTargetHost: document.getElementById('printTargetHost'),
  printScannedAt: document.getElementById('printScannedAt'),
  scoreGauge: document.getElementById('scoreGauge'),
  scoreValue: document.getElementById('scoreValue'),
  gradeValue: document.getElementById('gradeValue'),
  metaFinalUrl: document.getElementById('metaFinalUrl'),
  metaCounts: document.getElementById('metaCounts'),
  metaStatus: document.getElementById('metaStatus'),
  metaIp: document.getElementById('metaIp'),
  metaServer: document.getElementById('metaServer'),
  metaTls: document.getElementById('metaTls'),
  metaDuration: document.getElementById('metaDuration'),
  metaScannedAt: document.getElementById('metaScannedAt'),
  categoriesGrid: document.getElementById('categoriesGrid'),
  priorityList: document.getElementById('priorityList'),
  priorityMoreNote: document.getElementById('priorityMoreNote'),
  filterBar: document.getElementById('filterBar'),
  filterAllBtn: document.getElementById('filterAllBtn'),
  filterFailBtn: document.getElementById('filterFailBtn'),
  filterWarnBtn: document.getElementById('filterWarnBtn'),
  filterPassBtn: document.getElementById('filterPassBtn'),
  filterInfoBtn: document.getElementById('filterInfoBtn'),
  findingsContainer: document.getElementById('findingsContainer'),
  externalGrid: document.getElementById('externalGrid'),
  exportJsonBtn: document.getElementById('exportJsonBtn'),
  exportCsvBtn: document.getElementById('exportCsvBtn'),
  printBtn: document.getElementById('printBtn'),
  historyList: document.getElementById('historyList'),
  clearHistoryBtn: document.getElementById('clearHistoryBtn'),
};

function detectInitialLang() {
  const params = new URLSearchParams(window.location.search);
  const urlLang = params.get('lang');
  if (urlLang && (urlLang.startsWith('pl') || urlLang.startsWith('en'))) {
    return normalizeLang(urlLang);
  }
  try {
    const saved = localStorage.getItem(STORAGE_LANG);
    if (saved === 'pl' || saved === 'en') return saved;
  } catch {
    // Ignore storage failures.
  }
  if ((navigator.language || '').toLowerCase().startsWith('pl')) {
    return 'pl';
  }
  return 'en';
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function scoreTone(score) {
  if (score === null || score === undefined) return 'tone-na';
  if (score >= 80) return 'tone-good';
  if (score >= 55) return 'tone-warn';
  return 'tone-bad';
}

function applyStaticTranslations() {
  document.documentElement.lang = state.lang;
  els.langEn.classList.toggle('active', state.lang === 'en');
  els.langPl.classList.toggle('active', state.lang === 'pl');

  document.querySelectorAll('[data-i18n]').forEach((node) => {
    const key = node.getAttribute('data-i18n');
    if (key === 'ui.scanBtn' && state.loading) {
      node.textContent = t(state.lang, 'ui.scanningBtn');
      return;
    }
    node.textContent = t(state.lang, key);
  });

  document.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
    const key = node.getAttribute('data-i18n-placeholder');
    node.setAttribute('placeholder', t(state.lang, key));
  });

  if (state.loading) {
    updateProgressText();
  }
  renderHistory();
  if (state.report) {
    renderReport();
  }
}

function setLanguage(lang) {
  const next = normalizeLang(lang);
  if (state.lang === next) return;
  state.lang = next;
  try {
    localStorage.setItem(STORAGE_LANG, next);
  } catch {
    // Ignore storage failures.
  }
  applyStaticTranslations();
setInterval(() => {
  getHistory();
  renderHistory();
}, 60_000);
}

function updateProgressText() {
  const steps = messages[state.lang].ui.progressSteps;
  const idx = state.progressIndex % steps.length;
  els.loadingText.textContent = steps[idx];
}

function setLoading(isLoading) {
  state.loading = isLoading;
  els.scanBtn.disabled = isLoading;
  els.scanBtn.textContent = t(state.lang, isLoading ? 'ui.scanningBtn' : 'ui.scanBtn');
  els.loadingBox.classList.toggle('hidden', !isLoading);

  if (state.progressTimer) {
    clearInterval(state.progressTimer);
    state.progressTimer = null;
  }

  if (isLoading) {
    state.progressIndex = 0;
    updateProgressText();
    state.progressTimer = setInterval(() => {
      state.progressIndex++;
      updateProgressText();
    }, 1400);
  }
}

function showError(message) {
  els.errorBox.textContent = message;
  els.errorBox.classList.remove('hidden');
}

function hideError() {
  els.errorBox.textContent = '';
  els.errorBox.classList.add('hidden');
}

function getHistory() {
  try {
    const raw = localStorage.getItem(STORAGE_HISTORY);
    const parsed = JSON.parse(raw || '[]');
    if (!Array.isArray(parsed)) return [];
    const cutoff = Date.now() - HISTORY_TTL_MS;
    const fresh = parsed.filter((item) => {
      if (!item || typeof item !== 'object') return false;
      const ts =
        typeof item.savedAt === 'number' && Number.isFinite(item.savedAt)
          ? item.savedAt
          : Date.parse(item.date || '');
      return Number.isFinite(ts) && ts >= cutoff;
    });
    if (fresh.length !== parsed.length) {
      if (fresh.length === 0) {
        localStorage.removeItem(STORAGE_HISTORY);
      } else {
        localStorage.setItem(STORAGE_HISTORY, JSON.stringify(fresh));
      }
    }
    return fresh;
  } catch {
    return [];
  }
}

function saveHistoryEntry(report) {
  const entry = {
    url: report.finalUrl || report.target,
    score: report.score.overall,
    grade: report.score.grade,
    date: report.scannedAt,
    savedAt: Date.now(),
  };
  const list = getHistory().filter((item) => item.url !== entry.url);
  list.unshift(entry);
  try {
    localStorage.setItem(STORAGE_HISTORY, JSON.stringify(list.slice(0, MAX_HISTORY)));
  } catch {
    // Ignore storage failures.
  }
}

function renderHistory() {
  const list = getHistory();
  clear(els.historyList);

  if (!list.length) {
    els.clearHistoryBtn.classList.add('hidden');
    els.historyList.appendChild(el('p', 'empty-msg', t(state.lang, 'ui.historyEmpty')));
    return;
  }

  els.clearHistoryBtn.classList.remove('hidden');
  for (const item of list) {
    const btn = el('button', 'history-item');
    btn.type = 'button';
    btn.addEventListener('click', () => {
      els.targetInput.value = item.url;
      runScan();
    });

    btn.appendChild(el('span', 'history-url', item.url));

    const meta = el('span', 'history-meta');
    const scoreText =
      item.score === null || item.score === undefined
        ? 'N/A'
        : `${item.score}/100 (${item.grade})`;
    meta.appendChild(el('span', `history-score ${scoreTone(item.score)}`, scoreText));
    const dateStr = item.date ? new Date(item.date).toLocaleString(state.lang) : '';
    meta.appendChild(el('span', '', dateStr));

    btn.appendChild(meta);
    els.historyList.appendChild(btn);
  }
}

function renderFilterChips(counts) {
  const failCount = (counts.fail || 0) + (counts.error || 0);
  const total = (counts.pass || 0) + (counts.warn || 0) + failCount + (counts.info || 0);

  els.filterAllBtn.textContent = `${t(state.lang, 'ui.filterAll')} (${total})`;
  els.filterFailBtn.textContent = `${t(state.lang, 'ui.filterFail')} (${failCount})`;
  els.filterWarnBtn.textContent = `${t(state.lang, 'ui.filterWarn')} (${counts.warn || 0})`;
  els.filterPassBtn.textContent = `${t(state.lang, 'ui.filterPass')} (${counts.pass || 0})`;
  els.filterInfoBtn.textContent = `${t(state.lang, 'ui.filterInfo')} (${counts.info || 0})`;

  els.filterBar.querySelectorAll('.chip').forEach((chip) => {
    chip.classList.toggle('active', chip.dataset.filter === state.filter);
  });
}

function renderCategories(categories) {
  clear(els.categoriesGrid);
  for (const [cat, data] of Object.entries(categories)) {
    const card = el('div', 'category-card');
    const top = el('div', 'cat-top');
    top.appendChild(el('span', 'cat-name', t(state.lang, `categories.${cat}`)));

    const tone = scoreTone(data.score);
    const val = data.score === null ? t(state.lang, 'ui.notAvailable') : `${data.score}`;
    top.appendChild(el('span', `cat-score ${tone}`, val));
    card.appendChild(top);

    const track = el('div', 'bar-track');
    const fill = el('div', `bar-fill ${tone}`);
    fill.style.setProperty('--score', String(data.score ?? 0));
    track.appendChild(fill);
    card.appendChild(track);

    const counts = el('div', 'cat-counts');
    counts.appendChild(el('span', '', `✔ ${data.pass}`));
    counts.appendChild(el('span', '', `⚠ ${data.warn}`));
    counts.appendChild(el('span', '', `✖ ${data.fail}`));
    counts.appendChild(el('span', '', `ℹ ${data.info}`));
    card.appendChild(counts);

    els.categoriesGrid.appendChild(card);
  }
}

function renderPriorityIssues(report) {
  clear(els.priorityList);
  els.priorityMoreNote.classList.add('hidden');
  els.priorityMoreNote.textContent = '';

  const issues = report.findings
    .filter((f) => f.status === 'fail' || f.status === 'error' || f.status === 'warn')
    .slice()
    .sort((a, b) => {
      const st = (STATUS_RANK[b.status] ?? 0) - (STATUS_RANK[a.status] ?? 0);
      if (st !== 0) return st;
      const sv = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
      if (sv !== 0) return sv;
      return (b.weight ?? 0) - (a.weight ?? 0);
    });

  if (issues.length === 0) {
    els.priorityList.appendChild(el('div', 'priority-ok', `✔ ${t(state.lang, 'ui.priorityEmpty')}`));
    return;
  }

  const topItems = issues.slice(0, MAX_PRIORITY_ITEMS);
  for (const item of topItems) {
    const row = el('div', 'priority-row');
    row.appendChild(el('span', `badge status-${item.status}`, t(state.lang, `status.${item.status}`)));
    row.appendChild(el('span', 'priority-cat', t(state.lang, `categories.${item.category}`)));

    const textWrap = el('div', 'priority-text');
    textWrap.appendChild(el('span', 'priority-title', item.title));
    textWrap.appendChild(el('span', 'priority-sep', '—'));
    textWrap.appendChild(el('span', 'priority-msg', item.message));
    row.appendChild(textWrap);

    els.priorityList.appendChild(row);
  }

  const remaining = issues.length - topItems.length;
  if (remaining > 0) {
    els.priorityMoreNote.textContent = t(state.lang, 'ui.priorityMore', { count: remaining });
    els.priorityMoreNote.classList.remove('hidden');
  }
}

function matchesFilter(finding) {
  if (state.filter === 'all') return true;
  if (state.filter === 'fail') return finding.status === 'fail' || finding.status === 'error';
  return finding.status === state.filter;
}

function renderFindings(report) {
  clear(els.findingsContainer);
  const categoryOrder = Object.keys(report.score.categories);
  let totalRendered = 0;

  for (const cat of categoryOrder) {
    const items = report.findings.filter((f) => f.category === cat && matchesFilter(f));
    if (!items.length) continue;

    const group = el('div', 'findings-group');
    group.appendChild(el('h3', 'group-title', t(state.lang, `categories.${cat}`)));

    for (const f of items) {
      totalRendered++;
      const details = el('details', 'finding');
      details.dataset.status = f.status;
      if (f.status === 'fail' || f.status === 'error') {
        details.open = true;
      }

      const summary = el('summary');
      const badge = el('span', `badge status-${f.status}`, t(state.lang, `status.${f.status}`));
      summary.appendChild(badge);

      const head = el('div', 'finding-head');
      head.appendChild(el('div', 'finding-title', f.title));
      head.appendChild(el('div', 'finding-msg', f.message));
      summary.appendChild(head);
      details.appendChild(summary);

      if (f.recommendation || f.evidence) {
        const body = el('div', 'finding-body');
        if (f.recommendation) {
          const recBlock = el('div', 'detail-block');
          recBlock.appendChild(el('div', 'detail-label', t(state.lang, 'ui.recommendationLabel')));
          recBlock.appendChild(el('p', 'detail-text', f.recommendation));
          body.appendChild(recBlock);
        }
        if (f.evidence) {
          const evBlock = el('div', 'detail-block');
          evBlock.appendChild(el('div', 'detail-label', t(state.lang, 'ui.evidenceLabel')));
          evBlock.appendChild(el('pre', 'evidence-pre', f.evidence));
          body.appendChild(evBlock);
        }
        details.appendChild(body);
      }

      group.appendChild(details);
    }

    els.findingsContainer.appendChild(group);
  }

  if (totalRendered === 0) {
    els.findingsContainer.appendChild(
      el('p', 'empty-msg', t(state.lang, 'ui.noFindingsMatch'))
    );
  }
}

function renderExternalTools(targetUrl) {
  clear(els.externalGrid);
  let host;
  let fullUrl;
  try {
    const parsed = new URL(targetUrl);
    host = parsed.hostname;
    fullUrl = parsed.href;
  } catch {
    return;
  }

  const encHost = encodeURIComponent(host);
  const encUrl = encodeURIComponent(fullUrl);
  const desc = messages[state.lang].ui.externalTools;

  const tools = [
    { name: 'SSL Labs', desc: desc.sslLabs, url: `https://www.ssllabs.com/ssltest/analyze.html?d=${encHost}` },
    { name: 'Mozilla Observatory', desc: desc.observatory, url: `https://developer.mozilla.org/en-US/observatory/analyze?host=${encHost}` },
    { name: 'securityheaders.com', desc: desc.securityHeaders, url: `https://securityheaders.com/?q=${encUrl}&followRedirects=on` },
    { name: 'Sucuri SiteCheck', desc: desc.sucuri, url: `https://sitecheck.sucuri.net/results/${encHost}` },
    { name: 'VirusTotal', desc: desc.virusTotal, url: `https://www.virustotal.com/gui/domain/${encHost}` },
    { name: 'urlscan.io', desc: desc.urlscan, url: `https://urlscan.io/domain/${encHost}` },
    { name: 'PageSpeed Insights', desc: desc.pageSpeed, url: `https://pagespeed.web.dev/analysis?url=${encUrl}` },
    { name: 'W3C Validator', desc: desc.w3c, url: `https://validator.w3.org/nu/?doc=${encUrl}` },
  ];

  for (const tool of tools) {
    const card = el('div', 'ext-card');
    const top = el('div');
    top.appendChild(el('h3', '', tool.name));
    top.appendChild(el('p', '', tool.desc));
    card.appendChild(top);

    const link = el('a', 'ext-link', t(state.lang, 'ui.openExternal'));
    link.href = tool.url;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    card.appendChild(link);

    els.externalGrid.appendChild(card);
  }
}

function extractHostLabel(urlStr) {
  try {
    return new URL(urlStr).host;
  } catch {
    return urlStr || '-';
  }
}

function renderCountsInline(counts) {
  clear(els.metaCounts);
  const failCount = (counts.fail || 0) + (counts.error || 0);
  els.metaCounts.appendChild(el('span', '', `✔ ${counts.pass || 0}`));
  els.metaCounts.appendChild(el('span', '', `⚠ ${counts.warn || 0}`));
  els.metaCounts.appendChild(el('span', '', `✖ ${failCount}`));
  els.metaCounts.appendChild(el('span', '', `ℹ ${counts.info || 0}`));
}

function renderReport() {
  if (!state.report) return;
  const localized = localizeReport(state.report, state.lang);
  const na = t(state.lang, 'ui.notAvailable');

  els.resultsSection.classList.remove('hidden');

  const overall = localized.score.overall;
  const tone = scoreTone(overall);
  els.scoreGauge.classList.remove('tone-good', 'tone-warn', 'tone-bad', 'tone-na');
  els.scoreGauge.classList.add(tone);
  els.scoreGauge.style.setProperty('--score', String(overall ?? 0));
  els.scoreValue.textContent = overall === null ? '--' : String(overall);
  els.gradeValue.textContent = localized.score.grade || na;

  const finalUrl = localized.finalUrl || localized.target || na;
  const dateFormatted = localized.scannedAt
    ? new Date(localized.scannedAt).toLocaleString(state.lang)
    : na;

  els.printTargetHost.textContent = extractHostLabel(finalUrl);
  els.printScannedAt.textContent = dateFormatted;

  els.metaFinalUrl.textContent = finalUrl;
  renderCountsInline(localized.score.counts);
  els.metaStatus.textContent = localized.meta?.status ? String(localized.meta.status) : na;
  els.metaIp.textContent = localized.meta?.ip || na;
  els.metaServer.textContent = localized.meta?.server || na;
  if (localized.meta?.tls?.protocol) {
    const parts = [localized.meta.tls.protocol];
    if (localized.meta.tls.alpn) parts.push(localized.meta.tls.alpn);
    els.metaTls.textContent = parts.join(' / ');
  } else {
    els.metaTls.textContent = na;
  }
  els.metaDuration.textContent = `${localized.durationMs} ms`;
  els.metaScannedAt.textContent = dateFormatted;

  renderCategories(localized.score.categories);
  renderPriorityIssues(localized);
  renderFilterChips(localized.score.counts);
  renderFindings(localized);
  renderExternalTools(finalUrl);
}

function prepareForPrint() {
  if (!state.report || state.printSnapshot) return;
  const prevFilter = state.filter;
  const prevTitle = document.title;

  if (prevFilter !== 'all') {
    state.filter = 'all';
    renderReport();
  }

  const detailsNodes = Array.from(els.findingsContainer.querySelectorAll('details.finding'));
  const openStates = detailsNodes.map((d) => d.open);

  for (const d of detailsNodes) {
    const st = d.dataset.status;
    d.open = st === 'fail' || st === 'error' || st === 'warn';
  }

  const host = extractHostLabel(state.report.finalUrl || state.report.target).replace(/[^a-zA-Z0-9.-]/g, '_');
  const day = (state.report.scannedAt || new Date().toISOString()).slice(0, 10);
  document.title = `CyberAudit-${host}-${day}`;

  state.printSnapshot = { prevFilter, prevTitle, openStates };
}

function restoreAfterPrint() {
  if (!state.printSnapshot) return;
  const { prevFilter, prevTitle, openStates } = state.printSnapshot;
  state.printSnapshot = null;
  document.title = prevTitle;

  if (prevFilter !== 'all') {
    state.filter = prevFilter;
    renderReport();
    return;
  }

  const detailsNodes = Array.from(els.findingsContainer.querySelectorAll('details.finding'));
  detailsNodes.forEach((d, i) => {
    if (i < openStates.length) d.open = openStates[i];
  });
}

async function runScan() {
  const url = els.targetInput.value.trim();
  if (!url) {
    showError(t(state.lang, 'ui.errors.INVALID_URL'));
    return;
  }

  hideError();
  setLoading(true);
  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url,
        lang: state.lang,
        probes: els.probesCheckbox.checked,
      }),
    });

    const data = await res.json();
    if (!res.ok) {
      const msg = data?.error?.message || t(state.lang, 'ui.errors.INTERNAL');
      showError(msg);
      return;
    }

    state.report = data;
    state.filter = 'all';
    saveHistoryEntry(data);
    renderHistory();
    renderReport();
  } catch {
    showError(t(state.lang, 'ui.errors.INTERNAL'));
  } finally {
    setLoading(false);
  }
}

function downloadBlob(content, mime, filename) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function exportJson() {
  if (!state.report) return;
  const localized = localizeReport(state.report, state.lang);
  downloadBlob(
    JSON.stringify(localized, null, 2),
    'application/json;charset=utf-8',
    'cyberaudit-report.json'
  );
}

function exportCsv() {
  if (!state.report) return;
  const localized = localizeReport(state.report, state.lang);
  const cols = messages[state.lang].ui.csvColumns;
  const rows = [
    [cols.category, cols.check, cols.status, cols.severity, cols.message, cols.recommendation],
    ...localized.findings.map((f) => [
      t(state.lang, `categories.${f.category}`),
      f.title,
      t(state.lang, `status.${f.status}`),
      t(state.lang, `severity.${f.severity}`),
      f.message,
      f.recommendation || '',
    ]),
  ];
  const csv =
    '\uFEFF' +
    rows
      .map((row) => row.map((v) => '"' + String(v).replace(/"/g, '""') + '"').join(';'))
      .join('\n');
  downloadBlob(csv, 'text/csv;charset=utf-8', 'cyberaudit-report.csv');
}

// Event bindings
els.langEn.addEventListener('click', () => setLanguage('en'));
els.langPl.addEventListener('click', () => setLanguage('pl'));

els.scanForm.addEventListener('submit', (e) => {
  e.preventDefault();
  if (!state.loading) runScan();
});

els.filterBar.addEventListener('click', (e) => {
  const btn = e.target.closest('.chip');
  if (!btn || !btn.dataset.filter) return;
  state.filter = btn.dataset.filter;
  if (state.report) renderReport();
});

els.exportJsonBtn.addEventListener('click', exportJson);
els.exportCsvBtn.addEventListener('click', exportCsv);
els.printBtn.addEventListener('click', () => {
  prepareForPrint();
  window.print();
  restoreAfterPrint();
});

window.addEventListener('beforeprint', prepareForPrint);
window.addEventListener('afterprint', restoreAfterPrint);

els.clearHistoryBtn.addEventListener('click', () => {
  try {
    localStorage.removeItem(STORAGE_HISTORY);
  } catch {
    // Ignore storage failures.
  }
  renderHistory();
});

applyStaticTranslations();
setInterval(() => {
  getHistory();
  renderHistory();
}, 60_000);
