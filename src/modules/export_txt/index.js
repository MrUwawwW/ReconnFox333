'use strict';

const path = require('path');
const fsx = require('../../utils/fsx');
const {
  normalizeUrl,
  normalizeHost,
  dedupe,
  isExcludedMedia,
  statusSortValue,
  statusLine,
  statusLabel,
} = require('../../utils/url');
const { OUTPUT_DIR, PROJECT_ROOT } = require('../../config/config');

function outputDirectory(ctx) {
  const configured = (ctx.config && ctx.config.outputDir) || OUTPUT_DIR;
  const absolute = path.isAbsolute(configured)
    ? configured
    : path.resolve(PROJECT_ROOT, configured);
  fsx.ensureDir(absolute);
  return absolute;
}

function numberStatus(value) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function readSubdomains(ctx) {
  const records = ctx.ws.readJson('subdomains.json', []) || [];
  const fromJson = records
    .map((item) => (typeof item === 'string' ? item : item.host))
    .map(normalizeHost)
    .filter(Boolean);
  const fromTxt = ctx.ws.readLines('subdomains.txt').map(normalizeHost).filter(Boolean);
  return dedupe([...fromJson, ...fromTxt]).sort();
}

function readProbed(ctx) {
  const records = ctx.ws.readJson('live.json', []) || [];
  const map = new Map();
  for (const record of records) {
    const url = normalizeUrl(record.url || record.final_url);
    if (!url || isExcludedMedia(url)) continue;
    map.set(url, {
      url,
      status_code: numberStatus(record.status_code != null ? record.status_code : record.status),
      redirect_url: record.redirect_url || null,
    });
  }
  if (map.size === 0) {
    for (const url of ctx.ws.readLines('live.txt')) {
      const normalized = normalizeUrl(url);
      if (normalized && !isExcludedMedia(normalized)) {
        map.set(normalized, { url: normalized, status_code: null, redirect_url: null });
      }
    }
  }
  return Array.from(map.values());
}

function readCrawled(ctx) {
  const records = ctx.ws.readJson('crawled.json', []) || [];
  const map = new Map();
  for (const record of records) {
    const url = normalizeUrl(record.url);
    if (!url || isExcludedMedia(url)) continue;
    map.set(url, {
      url,
      status_code: numberStatus(record.status_code),
      redirect_url: record.redirect_url || null,
    });
  }
  if (map.size === 0) {
    for (const url of ctx.ws.readLines('crawled.txt')) {
      const normalized = normalizeUrl(url);
      if (normalized && !isExcludedMedia(normalized)) {
        map.set(normalized, { url: normalized, status_code: null, redirect_url: null });
      }
    }
  }
  return Array.from(map.values());
}

function readSensitive(ctx) {
  const records = ctx.ws.readJson('sensitive_findings.json', []) || [];
  const map = new Map();
  for (const record of records) {
    const url = normalizeUrl(record.url);
    if (!url) continue;
    const key = `${url}|${record.status_code || ''}|${record.category || ''}|${record.match || ''}`;
    const confidence = Number(record.true_score != null ? record.true_score : record.confidence);
    const trueScore = Number.isFinite(confidence)
      ? Math.max(0, Math.min(100, Math.round(confidence)))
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
    map.set(key, {
      url,
      status_code: numberStatus(record.status_code),
      category: record.category || 'Unknown',
      match: String(record.match || '').slice(0, 240),
      confidence: trueScore,
      true_score: trueScore,
      false_score: falseScore,
      false_positive_score: falseScore,
      false_negative_score: falseNegativeScore,
      verdict: record.verdict || (trueScore == null ? 'unknown' : trueScore >= 85 ? 'likely-true' : trueScore >= 65 ? 'needs-review' : trueScore >= 45 ? 'weak' : 'likely-false'),
      evidence: record.evidence || 'path',
      source: record.source || 'unknown',
      manual_test: record.manual_test || '',
    });
  }
  return Array.from(map.values());
}

function readDorkQueries(ctx) {
  return (ctx.ws.readJson('dork-queries.json', []) || [])
    .filter((record) => record && record.query)
    .map((record) => ({
      category: record.category || 'Custom',
      query: record.query,
      links: record.links || {},
    }));
}

function readDorkUrls(ctx) {
  const records = ctx.ws.readJson('dork.json', []) || [];
  const map = new Map();
  for (const record of records) {
    const url = normalizeUrl(record.url);
    if (!url) continue;
    const trueScore = Number(record.true_score);
    const falsePositive = Number(record.false_positive_score != null ? record.false_positive_score : record.false_score);
    const falseNegative = Number(record.false_negative_score);
    map.set(url, {
      url,
      status_code: numberStatus(record.status_code),
      redirect_url: record.redirect_url || null,
      category: record.category || 'Dork',
      query: record.query || '',
      engine: record.engine || '',
      true_score: Number.isFinite(trueScore) ? Math.max(0, Math.min(100, Math.round(trueScore))) : null,
      false_score: Number.isFinite(falsePositive) ? Math.max(0, Math.min(100, Math.round(falsePositive))) : null,
      false_positive_score: Number.isFinite(falsePositive) ? Math.max(0, Math.min(100, Math.round(falsePositive))) : null,
      false_negative_score: Number.isFinite(falseNegative) ? Math.max(0, Math.min(100, Math.round(falseNegative))) : null,
      verdict: record.verdict || 'unknown',
    });
  }
  if (map.size === 0) {
    for (const url of ctx.ws.readLines('dork-urls.txt')) {
      const normalized = normalizeUrl(url);
      if (normalized) {
        map.set(normalized, {
          url: normalized,
          status_code: null,
          redirect_url: null,
          category: 'Dork',
          query: '',
          engine: '',
        });
      }
    }
  }
  return Array.from(map.values());
}

function readVulnCandidates(ctx) {
  const lines = ctx.ws.readLines('vuln_candidates.txt');
  if (lines.length) return lines.join('\n');
  const data = ctx.ws.readJson('vuln_candidates.json', null);
  if (!data || !data.categories) return '';
  const output = ['# Vulnerability Candidates', `Total: ${Number(data.total) || 0}`];
  for (const [category, list] of Object.entries(data.categories)) {
    if (!Array.isArray(list) || !list.length) continue;
    output.push('', `## ${category} (${list.length})`);
    for (const item of list) {
      output.push(
        `[${item.status_code == null ? '---' : item.status_code}] [true ${item.true_score}% / FP ${item.false_positive_score}% / FN ${item.false_negative_score}%] [${item.verdict}] ${item.url} -> ${item.match}`
      );
    }
  }
  return output.join('\n');
}

function sortSensitive(records) {
  return records.slice().sort((a, b) => {
    const ca = a.true_score == null ? -1 : a.true_score;
    const cb = b.true_score == null ? -1 : b.true_score;
    if (cb !== ca) return cb - ca;
    const sa = statusSortValue(a.status_code);
    const sb = statusSortValue(b.status_code);
    if (sa !== sb) return sa - sb;
    return a.url.localeCompare(b.url);
  });
}

function sortByStatus(records) {
  return records.slice().sort((a, b) => {
    const sa = statusSortValue(a.status_code);
    const sb = statusSortValue(b.status_code);
    if (sa !== sb) return sa - sb;
    return a.url.localeCompare(b.url);
  });
}

function curlCommand(url) {
  return `curl -i -s -k -L --max-time 15 "${url}"`;
}

function withCurl(line, url, enabled, manualTest) {
  if (!enabled) return line;
  return `${line}\n  Test: ${manualTest || curlCommand(url)}`;
}

function writeExport(ctx, outDir, name, label, text) {
  const rootPath = path.join(outDir, name);
  const localDir = ctx.ws.path('exports');
  const localPath = path.join(localDir, name);
  fsx.writeText(rootPath, text);
  fsx.writeText(localPath, text);
  return {
    name,
    label,
    size: fsx.fileSize(localPath),
    path: localPath,
    outputPath: rootPath,
    lines: text ? text.split(/\r?\n/).filter(Boolean).length : 0,
  };
}

async function run(ctx) {
  ctx.data = ctx.data || {};
  const outDir = outputDirectory(ctx);
  const timestamp = ctx.exportTimestamp || fsx.timestamp();
  const withCurlEnabled = Boolean(ctx.options.withCurl);
  const maxUrls = Math.max(
    100,
    Number((ctx.options && ctx.options.reportMaxUrls) || ctx.config.defaults.reportMaxUrls) || 20000
  );

  const subdomains = readSubdomains(ctx);
  const probed = sortByStatus(readProbed(ctx));
  const crawled = sortByStatus(readCrawled(ctx));
  const sensitive = sortSensitive(readSensitive(ctx));
  const vulnCandidatesText = readVulnCandidates(ctx);
  const vulnCandidatesCount = Number(
    (ctx.ws.readJson('vuln_candidates.json', null) || {}).total
  ) || 0;
  const dorkQueries = readDorkQueries(ctx);
  const dorkUrls = sortSensitive(readDorkUrls(ctx));

  const subText = subdomains.join('\n') + (subdomains.length ? '\n' : '');
  const probedText = probed
    .slice(0, maxUrls)
    .map((record) => withCurl(statusLine(record.status_code, record.url, record.redirect_url), record.url, withCurlEnabled))
    .join('\n');
  const crawledText = crawled
    .slice(0, maxUrls)
    .map((record) =>
      withCurl(
        statusLine(record.status_code, record.url, record.redirect_url),
        record.url,
        withCurlEnabled
      )
    )
    .join('\n');
  const sensitiveText = sensitive
    .map((record) => {
      const trueScore = record.true_score == null ? 'n/a' : `${record.true_score}%`;
      const falseScore = record.false_positive_score == null
        ? record.false_score == null ? 'n/a' : `${record.false_score}%`
        : `${record.false_positive_score}%`;
      const falseNegative = record.false_negative_score == null ? 'n/a' : `${record.false_negative_score}%`;
      const source = record.source && record.source !== 'unknown' ? ` [${record.source}/${record.evidence}]` : '';
      return withCurl(
        `[${record.status_code == null ? '---' : record.status_code}] [true ${trueScore} / FP ${falseScore} / FN ${falseNegative}] [${record.verdict}] [${record.category}]${source} ${record.url} -> ${record.match}`,
        record.url,
        withCurlEnabled,
        record.manual_test
      );
    })
    .join('\n');

  const dorkQueryText = dorkQueries
    .map((record) => {
      const lines = [`[${record.category}] ${record.query}`];
      if (record.links.google) lines.push(`  Google: ${record.links.google}`);
      if (record.links.bing) lines.push(`  Bing:   ${record.links.bing}`);
      if (record.links.duckduckgo) lines.push(`  DDG:    ${record.links.duckduckgo}`);
      if (record.links.brave) lines.push(`  Brave:  ${record.links.brave}`);
      return lines.join('\n');
    })
    .join('\n\n');
  const dorkUrlText = dorkUrls
    .map((record) => {
      const redirect = record.redirect_url ? ` -> ${record.redirect_url}` : '';
      const trueScore = record.true_score == null ? 'n/a' : `${record.true_score}%`;
      const falsePositive = record.false_positive_score == null ? 'n/a' : `${record.false_positive_score}%`;
      const falseNegative = record.false_negative_score == null ? 'n/a' : `${record.false_negative_score}%`;
      return `[${statusLabel(record.status_code)}] [true ${trueScore} / FP ${falsePositive} / FN ${falseNegative}] [${record.verdict || 'unknown'}] [${record.category}] ${record.url}${redirect}${record.query ? ` <- ${record.query}` : ''}`;
    })
    .join('\n');

  const exports = [
    writeExport(ctx, outDir, `subdomains_${timestamp}.txt`, 'Subdomains', subText),
    writeExport(ctx, outDir, `probed_urls_${timestamp}.txt`, 'Probed URLs', probedText ? probedText + '\n' : ''),
    writeExport(ctx, outDir, `crawled_urls_${timestamp}.txt`, 'Crawled URLs', crawledText ? crawledText + '\n' : ''),
    writeExport(
      ctx,
      outDir,
      `sensitive_findings_${timestamp}.txt`,
      'Sensitive Findings',
      sensitiveText ? sensitiveText + '\n' : ''
    ),
    writeExport(
      ctx,
      outDir,
      `vuln_candidates_${timestamp}.txt`,
      'Vulnerability Candidates',
      vulnCandidatesText ? vulnCandidatesText + '\n' : ''
    ),
    writeExport(
      ctx,
      outDir,
      `dork_queries_${timestamp}.txt`,
      'Dork Queries',
      dorkQueryText ? dorkQueryText + '\n' : ''
    ),
    writeExport(
      ctx,
      outDir,
      `dork_urls_${timestamp}.txt`,
      'Dork URLs',
      dorkUrlText ? dorkUrlText + '\n' : ''
    ),
  ];

  ctx.ws.writeJson('exports.json', exports);
  ctx.data.exports = exports;

  const detail = `${exports.length} export file(s) written to ${outDir}`;
  ctx.logger.ok(`TXT export: ${detail}`);

  return {
    detail,
    counts: {
      exports: exports.length,
      subdomains: subdomains.length,
      probed: probed.length,
      crawled: crawled.length,
      sensitive: sensitive.length,
      vulnCandidates: vulnCandidatesCount,
      dorkQueries: dorkQueries.length,
      dorkUrls: dorkUrls.length,
    },
  };
}

module.exports = { name: 'export_txt', run };
