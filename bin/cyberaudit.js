#!/usr/bin/env node
import fs from 'node:fs/promises';
import { scan, TOOL_VERSION } from '../src/scanner.js';
import {
  localizeError,
  localizeReport,
  normalizeLang,
  t,
} from '../public/i18n/localize.js';

function defaultLang() {
  return /^pl/i.test(process.env.LANG || '') ? 'pl' : 'en';
}

function parseArgs(argv) {
  const opts = {
    url: null,
    lang: defaultLang(),
    json: false,
    output: null,
    failUnder: null,
    allowPrivate: false,
    probes: true,
    timeout: 15000,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--version' || arg === '-v') opts.version = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--allow-private') opts.allowPrivate = true;
    else if (arg === '--no-probes') opts.probes = false;
    else if (arg === '--lang') opts.lang = normalizeLang(argv[++i]);
    else if (arg.startsWith('--lang=')) opts.lang = normalizeLang(arg.slice(7));
    else if (arg === '--output' || arg === '-o') opts.output = argv[++i];
    else if (arg.startsWith('--output=')) opts.output = arg.slice(9);
    else if (arg === '--fail-under') opts.failUnder = Number(argv[++i]);
    else if (arg.startsWith('--fail-under=')) opts.failUnder = Number(arg.slice(13));
    else if (arg === '--timeout') opts.timeout = Number(argv[++i]);
    else if (arg.startsWith('--timeout=')) opts.timeout = Number(arg.slice(10));
    else if (!arg.startsWith('-') && !opts.url) opts.url = arg;
  }

  return opts;
}

function useColors() {
  return Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
}

function makeColorizer(enabled) {
  const wrap = (code) => (s) => (enabled ? `\x1b[${code}m${s}\x1b[0m` : String(s));
  return {
    bold: wrap('1'),
    dim: wrap('2'),
    green: wrap('32'),
    yellow: wrap('33'),
    red: wrap('31'),
    cyan: wrap('36'),
    blue: wrap('34'),
  };
}

function bar(score, width = 20) {
  if (score === null || score === undefined) return '░'.repeat(width);
  const filled = Math.round((Math.max(0, Math.min(100, score)) / 100) * width);
  return '█'.repeat(filled) + '░'.repeat(width - filled);
}

function scoreColor(c, score) {
  if (score === null || score === undefined) return c.dim;
  if (score >= 80) return c.green;
  if (score >= 55) return c.yellow;
  return c.red;
}

function statusIcon(c, status) {
  switch (status) {
    case 'pass':
      return c.green('✔');
    case 'warn':
      return c.yellow('⚠');
    case 'fail':
      return c.red('✖');
    case 'error':
      return c.red('!');
    default:
      return c.cyan('ℹ');
  }
}

function renderTextReport(report, lang) {
  const c = makeColorizer(useColors());
  const lines = [];

  lines.push('');
  lines.push(c.bold(`${t(lang, 'ui.cli.title')} v${report.tool.version}`));
  lines.push(c.dim('─'.repeat(56)));
  lines.push(`${t(lang, 'ui.cli.target')}:    ${report.target}`);
  lines.push(`${t(lang, 'ui.cli.finalUrl')}:  ${report.finalUrl}`);
  lines.push(`${t(lang, 'ui.cli.duration')}:  ${report.durationMs} ms`);
  const sc = report.score.overall;
  const scText = sc === null ? 'N/A' : `${sc}/100 (${report.score.grade})`;
  lines.push(`${t(lang, 'ui.cli.score')}:     ${scoreColor(c, sc)(c.bold(scText))}`);
  lines.push('');

  for (const [cat, stats] of Object.entries(report.score.categories)) {
    const label = t(lang, `categories.${cat}`).padEnd(18);
    const val = stats.score === null ? ' N/A' : `${String(stats.score).padStart(3)}/100`;
    lines.push(`  ${label} ${scoreColor(c, stats.score)(bar(stats.score))} ${val}`);
  }

  for (const cat of Object.keys(report.score.categories)) {
    const items = report.findings.filter((f) => f.category === cat);
    if (!items.length) continue;
    lines.push('');
    lines.push(c.bold(`[ ${t(lang, `categories.${cat}`)} ]`));
    for (const f of items) {
      lines.push(`  ${statusIcon(c, f.status)} ${c.bold(f.title)} — ${f.message}`);
      if (f.recommendation && (f.status === 'warn' || f.status === 'fail')) {
        lines.push(`      ${c.dim(`→ ${t(lang, 'ui.cli.fixPrefix')}: ${f.recommendation}`)}`);
      }
    }
  }

  lines.push('');
  return lines.join('\n');
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const lang = opts.lang;

  if (opts.version) {
    console.log(TOOL_VERSION);
    process.exit(0);
  }

  if (opts.help || !opts.url) {
    console.log(t(lang, 'ui.cli.help'));
    process.exit(opts.help ? 0 : 2);
  }

  try {
    const raw = await scan(opts.url, {
      allowPrivate: opts.allowPrivate,
      probes: opts.probes,
      timeout: Number.isFinite(opts.timeout) && opts.timeout > 0 ? opts.timeout : 15000,
    });
    const report = localizeReport(raw, lang);

    if (opts.output) {
      await fs.writeFile(opts.output, JSON.stringify(report, null, 2), 'utf8');
      if (!opts.json) {
        console.error(t(lang, 'ui.cli.savedTo', { file: opts.output }));
      }
    }

    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(renderTextReport(report, lang));
    }

    if (
      opts.failUnder !== null &&
      Number.isFinite(opts.failUnder) &&
      (report.score.overall === null || report.score.overall < opts.failUnder)
    ) {
      if (!opts.json) {
        console.error(
          t(lang, 'ui.cli.belowThreshold', {
            score: report.score.overall ?? 'N/A',
            threshold: opts.failUnder,
          })
        );
      }
      process.exit(1);
    }
  } catch (err) {
    const localized = localizeError(err?.code || 'INTERNAL', lang, err?.message);
    if (opts.json) {
      console.error(JSON.stringify({ error: localized }));
    } else {
      console.error(`Error [${localized.code}]: ${localized.message}`);
    }
    process.exit(2);
  }
}

main();
