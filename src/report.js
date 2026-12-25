'use strict';

const path = require('path');
const fsx = require('./utils/fsx');
const { resolveLogoPath } = require('./config/config');
const { STAGE_KEYS } = require('./pipeline');
const {
  classifyUrls,
  formatDuration,
  dedupe,
  normalizeHost,
  normalizeUrl,
  statusSortValue,
} = require('./utils/url');
const { version } = require('../package.json');

const TEMPLATE_PATH = path.join(__dirname, 'templates', 'report.html');

const OUTPUT_FILES = [
  ['Subdomains', 'subdomains.txt'],
  ['Subdomains (JSON)', 'subdomains.json'],
  ['Probe targets', 'targets.txt'],
  ['Probed URLs (JSON)', 'live.json'],
  ['Probed URLs', 'live.txt'],
  ['Crawled URLs (JSON)', 'crawled.json'],
  ['Crawled URLs', 'crawled.txt'],
  ['Sensitive findings (JSON)', 'sensitive_findings.json'],
  ['Sensitive findings', 'sensitive_findings.txt'],
  ['Vulnerability candidates (JSON)', 'vuln_candidates.json'],
  ['Vulnerability candidates', 'vuln_candidates.txt'],
  ['Directory findings', 'dirs.json'],
  ['TXT export manifest', 'exports.json'],
  ['Pipeline state', 'state.json'],
];

function readFirstExisting(ws, relPaths) {
  for (const rel of relPaths) {
    if (ws.exists(rel)) return ws.readLines(rel);
  }
  return [];
}

function buildFileList(ws) {
  const files = [];
  for (const [label, rel] of OUTPUT_FILES) {
    const full = ws.path(rel);
    if (!fsx.exists(full)) continue;
    files.push({ label, name: rel, href: rel, size: fsx.fileSize(full) });
  }
  return files;
}

function buildStages(state) {
  const order = new Map(STAGE_KEYS.map((k, i) => [k, i]));
  return Object.values(state.stages || {})
    .filter((s) => s && s.key)
    .sort((a, b) => (order.get(a.key) || 0) - (order.get(b.key) || 0))
    .map((s) => ({
      key: s.key,
      name: s.name,
      status: s.status,
      detail: s.detail || s.error || '',
      counts: s.counts || {},
      durationMs: s.durationMs || 0,
      duration: formatDuration(s.durationMs || 0),
    }));
}

function numberStatus(value) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function buildSubdomains(ws, live, domain) {
  const byHost = new Map();
  const root = normalizeHost(domain);
  const internal = (host) => root && (host === root || host.endsWith(`.${root}`));
  for (const record of live) {
    if (record.host && !byHost.has(record.host)) byHost.set(record.host, record);
  }
  const records = ws.readJson('subdomains.json', []) || [];
  if (records.length) {
    return records
      .map((item) => {
        const host = normalizeHost(typeof item === 'string' ? item : item.host);
        if (!host || !internal(host)) return null;
        const probed = byHost.get(host);
        return {
          host,
          status_code: numberStatus(
            item.status_code != null ? item.status_code : probed && probed.status_code
          ),
          redirect_url: item.redirect_url || (probed && probed.redirect_url) || null,
        };
      })
      .filter(Boolean)
      .sort((a, b) => a.host.localeCompare(b.host));
  }
  return ws
    .readLines('subdomains.txt')
    .map(normalizeHost)
    .filter(Boolean)
    .filter(internal)
    .map((host) => {
      const probed = byHost.get(host);
      return {
        host,
        status_code: probed ? probed.status_code : null,
        redirect_url: (probed && probed.redirect_url) || null,
      };
    })
    .sort((a, b) => a.host.localeCompare(b.host));
}

function normalizeLive(ws) {
  const live = ws.readJson('live.json', []) || [];
  return live
    .map((record) => ({
      ...record,
      host: record.host || normalizeHost(record.url || record.final_url) || '',
      status: numberStatus(record.status_code != null ? record.status_code : record.status),
      status_code: numberStatus(record.status_code != null ? record.status_code : record.status),
      redirect_url: record.redirect_url || null,
    }))
    .sort((a, b) => {
      const sa = statusSortValue(a.status_code);
      const sb = statusSortValue(b.status_code);
      if (sa !== sb) return sa - sb;
      return String(a.url || a.host).localeCompare(String(b.url || b.host));
    });
}

function normalizeCrawled(ws) {
  const records = ws.readJson('crawled.json', []) || [];
  if (records.length) {
    return records
      .map((record) => ({
        url: normalizeUrl(record.url) || record.url,
        status_code: numberStatus(record.status_code),
        redirect_url: record.redirect_url || null,
      }))
      .filter((record) => record.url)
      .sort((a, b) => {
        const sa = statusSortValue(a.status_code);
        const sb = statusSortValue(b.status_code);
        if (sa !== sb) return sa - sb;
        return a.url.localeCompare(b.url);
      });
  }
  return ws
    .readLines('crawled.txt')
    .map(normalizeUrl)
    .filter(Boolean)
    .map((url) => ({ url, status_code: null, redirect_url: null }));
}

function normalizeDork(ws) {
  return (ws.readJson('dork.json', []) || [])
    .map((record) => {
      const trueScore = Number(record.true_score);
      const falsePositive = Number(
        record.false_positive_score != null ? record.false_positive_score : record.false_score
      );
      const falseNegative = Number(record.false_negative_score);
      return {
        url: normalizeUrl(record.url) || record.url,
        status_code: numberStatus(record.status_code),
        redirect_url: record.redirect_url || null,
        category: record.category || 'Dork',
        query: record.query || '',
        engine: record.engine || '',
        true_score: Number.isFinite(trueScore)
          ? Math.max(0, Math.min(100, Math.round(trueScore)))
          : null,
        false_score: Number.isFinite(falsePositive)
          ? Math.max(0, Math.min(100, Math.round(falsePositive)))
          : null,
        false_positive_score: Number.isFinite(falsePositive)
          ? Math.max(0, Math.min(100, Math.round(falsePositive)))
          : null,
        false_negative_score: Number.isFinite(falseNegative)
          ? Math.max(0, Math.min(100, Math.round(falseNegative)))
          : null,
        verdict: record.verdict || 'unknown',
      };
    })
    .filter((record) => record.url)
    .sort((a, b) => {
      const ca = a.true_score == null ? -1 : a.true_score;
      const cb = b.true_score == null ? -1 : b.true_score;
      if (ca !== cb) return cb - ca;
      const sa = statusSortValue(a.status_code);
      const sb = statusSortValue(b.status_code);
      if (sa !== sb) return sa - sb;
      return a.url.localeCompare(b.url);
    });
}

function normalizeSensitive(ws) {
  return (ws.readJson('sensitive_findings.json', []) || [])
    .map((record) => {
      const rawTrue = Number(record.true_score != null ? record.true_score : record.confidence);
      const trueScore = Number.isFinite(rawTrue)
        ? Math.max(0, Math.min(100, Math.round(rawTrue)))
        : null;
      const rawFalse = Number(
        record.false_positive_score != null ? record.false_positive_score : record.false_score
      );
      const falseScore = Number.isFinite(rawFalse)
        ? Math.max(0, Math.min(100, Math.round(rawFalse)))
        : trueScore == null
          ? null
          : 100 - trueScore;
      const rawFalseNegative = Number(record.false_negative_score);
      const falseNegativeScore = Number.isFinite(rawFalseNegative)
        ? Math.max(0, Math.min(100, Math.round(rawFalseNegative)))
        : null;
      const verdict =
        record.verdict ||
        (trueScore == null
          ? 'unknown'
          : trueScore >= 85
            ? 'likely-true'
            : trueScore >= 65
              ? 'needs-review'
              : trueScore >= 45
                ? 'weak'
                : 'likely-false');
      return {
        url: normalizeUrl(record.url) || record.url,
        status_code: numberStatus(record.status_code),
        category: record.category || 'Unknown',
        match: String(record.match || ''),
        confidence: trueScore,
        true_score: trueScore,
        false_score: falseScore,
        false_positive_score: falseScore,
        false_negative_score: falseNegativeScore,
        verdict,
        evidence: record.evidence || 'path',
        source: record.source || 'unknown',
        manual_test: record.manual_test || '',
      };
    })
    .filter((record) => record.url)
    .sort((a, b) => {
      const ca = a.true_score == null ? -1 : a.true_score;
      const cb = b.true_score == null ? -1 : b.true_score;
      if (cb !== ca) return cb - ca;
      const sa = statusSortValue(a.status_code);
      const sb = statusSortValue(b.status_code);
      if (sa !== sb) return sa - sb;
      if (a.category !== b.category) return a.category.localeCompare(b.category);
      return a.url.localeCompare(b.url);
    });
}

function buildExports(ws) {
  const manifest = ws.readJson('exports.json', []) || [];
  return manifest
    .filter((item) => item && item.name)
    .map((item) => ({
      name: item.name,
      label: item.label || item.name,
      size: fsx.fileSize(ws.path('exports', item.name)),
      href: `exports/${item.name}`,
      count: item.lines || 0,
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

function buildReportData(ctx, state) {
  const { ws, domain, config } = ctx;

  const live = normalizeLive(ws);
  const subdomains = buildSubdomains(ws, live, domain);
  const crawled = normalizeCrawled(ws);
  const sensitive = normalizeSensitive(ws);
  const vulnCandidates = ws.readJson('vuln_candidates.json', null) || { total: 0, categories: {} };
  const dirs = ws.readJson('dirs.json', []) || [];
  const dorkQueries = ws.readJson('dork-queries.json', []) || [];
  const dorkUrls = normalizeDork(ws);
  const exports = buildExports(ws);
  const allFileUrls = ws.readLines('all-urls.txt').map(normalizeUrl).filter(Boolean);
  const dirUrls = (Array.isArray(dirs) ? dirs : []).flatMap((group) =>
    Array.isArray(group && group.findings) ? group.findings.map((item) => item.url) : []
  );

  const allUrls = dedupe([
    ...allFileUrls,
    ...live.map((record) => record.url || record.final_url).filter(Boolean),
    ...crawled.map((record) => record.url),
    ...dorkUrls.map((record) => record.url),
    ...sensitive.map((record) => record.url),
    ...dirUrls,
  ].filter(Boolean).map(normalizeUrl));

  const classified = classifyUrls(allUrls);

  const maxUrls = Math.max(
    100,
    Number((ctx.options && ctx.options.reportMaxUrls) || config.defaults.reportMaxUrls) || 20000
  );
  const crawledSample = crawled.slice(0, maxUrls);

  const statusBuckets = {};
  for (const rec of live) {
    const key = rec.status_code == null ? 'unknown' : String(rec.status_code);
    statusBuckets[key] = (statusBuckets[key] || 0) + 1;
  }

  const extEntries = Object.entries(classified.extensions)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 12);

  const summary = state.summary || {};
  const dirsCount = dirs.reduce(
    (acc, host) => acc + ((host && host.findings && host.findings.length) || 0),
    0
  );

  const stats = {
    subdomains: subdomains.length || summary.subdomains || 0,
    probed: live.length || summary.probed || summary.live || 0,
    live: live.length || summary.live || 0,
    crawled: crawled.length || summary.crawled || 0,
    sensitive: sensitive.length || summary.sensitive || 0,
    vulnCandidates: Number(vulnCandidates.total) || 0,
    dirs: dirsCount || summary.dirs || 0,
    dorkQueries: dorkQueries.length,
    dorkUrls: dorkUrls.length || summary.dorkUrls || 0,
    dorkTrueConfidence: dorkUrls.length
      ? Math.round(dorkUrls.reduce((sum, record) => sum + (record.true_score || 0), 0) / dorkUrls.length)
      : 0,
    dorkFalsePositive: dorkUrls.length
      ? Math.round(dorkUrls.reduce((sum, record) => sum + (record.false_positive_score || 0), 0) / dorkUrls.length)
      : 0,
    redirects: live.filter((record) => record.redirect_url).length,
    withParams: classified.withParams,
    sensitiveConfidence: sensitive.length
      ? Math.round(sensitive.reduce((sum, record) => sum + (record.true_score || 0), 0) / sensitive.length)
      : 0,
    sensitiveFalseConfidence: sensitive.length
      ? Math.round(sensitive.reduce((sum, record) => sum + (record.false_score || 0), 0) / sensitive.length)
      : 0,
    sensitiveFalseNegative: sensitive.length
      ? Math.round(sensitive.reduce((sum, record) => sum + (record.false_negative_score || 0), 0) / sensitive.length)
      : 0,
    sensitiveLikelyTrue: sensitive.filter((record) => record.verdict === 'likely-true').length,
    sensitiveNeedsReview: sensitive.filter((record) => record.verdict === 'needs-review').length,
  };

  const started = state.startedAt || null;
  const finished = state.finishedAt || null;
  const durationMs =
    started && finished
      ? Math.max(0, new Date(finished).getTime() - new Date(started).getTime())
      : null;

  const notes = [];
  if (crawled.length > crawledSample.length) {
    notes.push(
      `Report embeds the first ${crawledSample.length.toLocaleString()} of ${crawled.length.toLocaleString()} crawled URLs. The full list is in crawled.txt and the TXT export.`
    );
  }
  if (sensitive.length) {
    notes.push(
      'Sensitive findings are indicators from in-scope live, crawled, dorked and dirsearch URLs, parameters, high-signal sensitive-file probes and response secrets. True/false scores are heuristic estimates, not confirmed vulnerabilities.'
    );
  }
  if (dorkUrls.length) {
    notes.push(
      'Dork URLs are search-engine results filtered to the target scope. Dead or soft-404 results are omitted from sensitive findings; verify every hit manually before reporting it.'
    );
  }
  if (Number(vulnCandidates.total)) {
    notes.push(
      'Vulnerability candidates group URL/status pairs by category (open redirect, XSS, SQLi, LFI, SSRF, SSTI, command injection, CSRF, broken-link hijacking, IDOR). They are heuristic leads and require manual verification.'
    );
  }

  const meta = {
    tool: 'ReconnFox333',
    version,
    domain,
    workspace: ws.dir,
    generatedAt: new Date().toISOString(),
    startedAt: started,
    finishedAt: finished,
    durationMs,
    duration: durationMs != null ? formatDuration(durationMs) : '-',
    command: (ctx.originalArgv || []).join(' '),
    urlScope: ctx.options.urlScope || config.defaults.urlScope,
    delay: ctx.options.delay != null ? ctx.options.delay : config.defaults.delay,
    node: process.version,
    platform: `${process.platform} ${process.arch}`,
  };

  const tools = Object.values(ctx.tools || {}).map((t) => ({
    name: t.name,
    available: Boolean(t.available),
    install: t.install || '',
  }));

  const files = buildFileList(ws);
  for (const item of exports) {
    files.push({
      label: item.label,
      name: item.name,
      href: item.href,
      size: item.size,
    });
  }

  return {
    meta,
    stats,
    stages: buildStages(state),
    tools,
    subdomains,
    live,
    crawled: {
      total: crawled.length,
      shown: crawledSample.length,
      items: crawledSample,
    },
    sensitive,
    vulnCandidates,
    dirs,
    dorking: {
      queries: dorkQueries,
      urls: dorkUrls,
    },
    exports,
    statusBuckets,
    urls: {
      total: allUrls.length,
      withParams: classified.withParams,
      extensions: extEntries,
    },
    files,
    notes,
  };
}

function escapeForInlineJson(obj) {
  return JSON.stringify(obj).replace(/</g, '\\u003c');
}

function logoDataUri(config, ws) {
  const logoPath = resolveLogoPath(config);
  if (!logoPath) return '';
  const base64 = fsx.readBase64(logoPath);
  if (!base64) return '';
  fsx.copyFile(logoPath, ws.path('logo.png'));
  return `data:image/png;base64,${base64}`;
}

function generateReport(ctx, state) {
  const data = buildReportData(ctx, state);
  const template = fsx.readText(TEMPLATE_PATH);
  if (!template) {
    throw new Error(`Report template missing: ${TEMPLATE_PATH}`);
  }

  const logo = logoDataUri(ctx.config, ctx.ws);
  const html = template
    .replace(/__REPORT_TITLE__/g, () => `ReconnFox333 - ${data.meta.domain}`)
    .replace(/__VERSION__/g, () => version)
    .replace(/__LOGO_DATA_URI__/g, () => logo)
    .replace(/__REPORT_DATA_JSON__/g, () => escapeForInlineJson(data));

  const reportPath = ctx.ws.path('report.html');
  fsx.writeText(reportPath, html);

  fsx.writeJson(ctx.ws.path('summary.json'), {
    meta: data.meta,
    stats: data.stats,
    stages: data.stages,
  });

  return { reportPath, data };
}

module.exports = { generateReport, buildReportData, TEMPLATE_PATH };
