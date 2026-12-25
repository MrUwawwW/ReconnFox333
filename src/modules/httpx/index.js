'use strict';

const { runCmd } = require('../../utils/run');
const fsx = require('../../utils/fsx');
const { fetchUrl, mapLimit } = require('../../utils/http');
const {
  parseJsonLines,
  normalizeHost,
  normalizeUrl,
  dedupe,
  isExcludedMedia,
  urlInScope,
  statusSortValue,
  statusText,
} = require('../../utils/url');

function pick(obj, keys) {
  for (const key of keys) {
    if (obj[key] !== undefined && obj[key] !== null && obj[key] !== '') {
      return obj[key];
    }
  }
  return null;
}

function redirectOf(entry, url) {
  const location = pick(entry, ['location', 'redirect_location', 'redirect_url', 'redirect']);
  if (location) {
    try {
      return new URL(String(location), url || undefined).toString();
    } catch (_) {
      return String(location);
    }
  }
  const finalUrl = pick(entry, ['final_url', 'finalUrl']);
  if (finalUrl && url && finalUrl !== url) return finalUrl;
  return null;
}

function toRecord(entry) {
  const rawUrl = pick(entry, ['url', 'final_url', 'input']);
  const url = normalizeUrl(rawUrl);
  const host = normalizeHost(pick(entry, ['host', 'input', 'url']) || url);
  if (!url && !host) return null;
  const statusValue = pick(entry, ['status_code', 'status']);
  const status = statusValue != null && Number.isFinite(Number(statusValue)) ? Number(statusValue) : null;
  const tech = entry.tech || entry.technologies || [];
  return {
    host: host || '',
    url: url || (host ? `https://${host}` : ''),
    final_url: pick(entry, ['final_url', 'finalUrl']) || url || '',
    status,
    status_code: status,
    redirect_url: redirectOf(entry, url),
    title: String(entry.title || '').slice(0, 250),
    tech: Array.isArray(tech) ? tech : String(tech).split(',').map((s) => s.trim()).filter(Boolean),
    cname: Array.isArray(entry.cname) ? entry.cname.join(', ') : entry.cname || '',
    cdn: entry.cdn_name || entry.cdn || '',
    webserver: entry.webserver || entry.web_server || '',
    content_type: entry.content_type || '',
    content_length: entry.content_length != null ? Number(entry.content_length) : null,
    scheme: entry.scheme || '',
    port: entry.port || '',
  };
}

function liveLine(logger, record) {
  if (!logger || typeof logger.live !== 'function') return;
  logger.live(`[+] Running: httpx | [${statusText(record.status)}] ${record.url || record.host}`);
}

function httpArgs(ctx, listPath, outFile) {
  const d = ctx.config.defaults;
  const threads = ctx.options.threads || d.threads;
  const httpTimeout = ctx.options.httpTimeout || d.httpTimeout;
  return [
    '-l',
    listPath,
    '-silent',
    '-threads',
    String(threads),
    '-timeout',
    String(httpTimeout),
    '-retries',
    '2',
    '-status-code',
    '-title',
    '-tech-detect',
    '-cname',
    '-cdn',
    '-web-server',
    '-content-length',
    '-location',
    '-json',
    '-o',
    outFile,
    ...(d.httpxExtraArgs || []),
  ];
}

async function runHttpx(ctx, urls, outBase) {
  const tool = ctx.tools.httpx;
  const d = ctx.config.defaults;
  const timeout = (ctx.options.timeout || d.timeout) * 1000;
  const listPath = ctx.ws.raw(`${outBase}-input.txt`);
  const outFile = ctx.ws.raw(`${outBase}.json`);
  fsx.writeLines(listPath, urls);

  let streamBuffer = '';
  const onStdout = (chunk) => {
    streamBuffer += chunk;
    const lines = streamBuffer.split(/\r?\n/);
    streamBuffer = lines.pop() || '';
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const record = toRecord(JSON.parse(line));
        if (record) liveLine(ctx.logger, record);
      } catch (_) {
        /* ignore non-json output */
      }
    }
  };

  const argv = [...tool.cmd, ...httpArgs(ctx, listPath, outFile)];
  ctx.logger.info(`httpx: ${argv.join(' ')}`);
  fsx.remove(outFile);
  const result = await runCmd(argv, { cwd: ctx.ws.dir, timeout, onStdout });

  if (result.timedOut) {
    ctx.logger.warn(`httpx timed out after ${ctx.options.timeout}s`);
  } else if (result.code !== 0 && result.error) {
    ctx.logger.warn(`httpx error: ${result.error.message}`);
  }

  const fromFile = fsx.exists(outFile) ? parseJsonLines(fsx.readText(outFile)) : [];
  const fromStdout = parseJsonLines(result.stdout);
  return fromFile.length ? fromFile : fromStdout;
}

function sortRecords(records) {
  return records.sort((a, b) => {
    const sa = statusSortValue(a.status_code);
    const sb = statusSortValue(b.status_code);
    if (sa !== sb) return sa - sb;
    return String(a.url || a.host).localeCompare(String(b.url || b.host));
  });
}

async function nodeProbe(ctx, urls) {
  const d = ctx.config.defaults;
  const timeoutMs = (ctx.options.httpTimeout || d.httpTimeout) * 1000;
  const limit = Math.max(1, Math.min(Number(ctx.options.threads || d.threads), 10));
  return mapLimit(urls, limit, async (url) => {
    const res = await fetchUrl(url, { timeoutMs, maxRedirects: 3 });
    const record = {
      host: normalizeHost(url) || '',
      url,
      final_url: res.final_url,
      status: res.status_code || null,
      status_code: res.status_code || null,
      redirect_url: res.redirect_url || (res.final_url !== url ? res.final_url : null),
      title: '',
      tech: [],
      cname: '',
      cdn: '',
      webserver: '',
      content_type: res.content_type || '',
      content_length: res.content_length || null,
    };
    liveLine(ctx.logger, record);
    return record;
  });
}

async function nodeProbeTargets(ctx, targets) {
  const urls = [];
  for (const target of targets) {
    const raw = String(target || '').trim();
    const normalized = normalizeUrl(raw);
    if (normalized) {
      urls.push(normalized);
      if (/^https:/i.test(normalized)) {
        urls.push(normalized.replace(/^https:/i, 'http:'));
      } else if (/^http:/i.test(normalized)) {
        urls.push(normalized.replace(/^http:/i, 'https:'));
      }
      continue;
    }
    const authority = raw.replace(/^[a-z]+:\/\//i, '').split('/')[0];
    const host = normalizeHost(authority);
    if (!host) continue;
    const port = authority.match(/:(\d{1,5})$/);
    const suffix = port ? `:${port[1]}` : '';
    urls.push(`https://${host}${suffix}`);
    urls.push(`http://${host}${suffix}`);
  }

  const records = await nodeProbe(ctx, dedupe(urls));
  const byHost = new Map();
  for (const record of sortRecords(records)) {
    let key = record.host;
    if (record.url) {
      try {
        key = new URL(record.url).host || key;
      } catch (_) {
        /* keep normalized host */
      }
    }
    if (key && !byHost.has(key)) byHost.set(key, record);
  }
  return Array.from(byHost.values());
}

function indexRecords(records) {
  const byUrl = new Map();
  const byHost = new Map();
  for (const record of records) {
    if (record.url && !byUrl.has(record.url)) byUrl.set(record.url, record);
    if (record.host && !byHost.has(record.host)) byHost.set(record.host, record);
  }
  return { byUrl, byHost };
}

async function probeUrls(ctx, urls, options = {}) {
  const d = ctx.config.defaults;
  const requested = dedupe(
    (urls || [])
      .map(normalizeUrl)
      .filter(Boolean)
      .filter((url) => !isExcludedMedia(url))
  ).sort();

  const max = Number(options.max || d.grepMaxUrls || 0);
  const limited = max > 0 ? requested.slice(0, max) : requested;
  if (!limited.length) return [];

  const tool = ctx.tools.httpx;
  let records = [];
  if (tool && tool.available) {
    const entries = await runHttpx(ctx, limited, options.outBase || 'probe-urls');
    records = entries.map(toRecord).filter(Boolean);
  } else {
    ctx.logger.warn('httpx not found - probing URLs with built-in HTTP client');
    records = await nodeProbe(ctx, limited);
  }

  const normalized = sortRecords(
    records.filter((record) => {
      const key = record.url || record.final_url;
      return key && !isExcludedMedia(key);
    })
  );
  const { byUrl, byHost } = indexRecords(normalized);
  return limited.map((url) => {
    const host = normalizeHost(url);
    const exact = byUrl.get(url);
    if (exact) return exact;
    const hostRecord = byHost.get(host);
    if (hostRecord) {
      return {
        ...hostRecord,
        host: host || hostRecord.host,
        url,
        final_url: url,
        redirect_url: null,
      };
    }
    return {
      host: host || '',
      url,
      final_url: url,
      status: null,
      status_code: null,
      redirect_url: null,
      title: '',
      tech: [],
      cname: '',
      cdn: '',
      webserver: '',
      content_type: '',
      content_length: null,
    };
  });
}

async function run(ctx) {
  const { ws, logger, domain } = ctx;
  ctx.data = ctx.data || {};
  const tool = ctx.tools.httpx;

  const candidates = dedupe([domain, ...ws.readLines('subdomains.txt')]);
  const targets = candidates
    .filter((target) => urlInScope(target, domain, 'subs', ctx.exclude))
    .sort();
  if (targets.length < candidates.length) {
    logger.warn(`Ignoring ${candidates.length - targets.length} out-of-scope probe target(s)`);
  }
  ws.writeLines('targets.txt', targets);

  let entries = [];
  let live = [];
  if (tool && tool.available) {
    entries = await runHttpx(ctx, targets, 'httpx');
    const byKey = new Map();
    for (const entry of entries) {
      const record = toRecord(entry);
      if (!record) continue;
      const key = record.url || record.final_url || record.host;
      if (!byKey.has(key)) byKey.set(key, record);
    }
    live = sortRecords(Array.from(byKey.values()));
  } else {
    logger.warn('httpx not found - probing with built-in HTTP client');
    live = await nodeProbeTargets(ctx, targets);
    entries = live;
  }

  ws.writeJson('live.json', live);
  ws.writeLines(
    'live.txt',
    live.map((r) => r.url || r.final_url || (r.host ? `https://${r.host}` : '')).filter(Boolean)
  );
  fsx.writeLines(ws.raw('httpx.jsonl'), entries.map((e) => JSON.stringify(e)));

  const subdomains = ws.readJson('subdomains.json', []) || [];
  const { byHost } = indexRecords(live);
  const enriched = subdomains.map((item) => {
    const host = typeof item === 'string' ? item : item.host;
    const record = byHost.get(host);
    return {
      host,
      status_code: record ? record.status_code : null,
      redirect_url: record ? record.redirect_url : null,
    };
  });
  ws.writeJson('subdomains.json', enriched);

  const statusBuckets = {};
  for (const rec of live) {
    const key = rec.status_code == null ? 'unknown' : String(rec.status_code);
    statusBuckets[key] = (statusBuckets[key] || 0) + 1;
  }

  const detail = `${live.length} live HTTP service(s) from ${targets.length} target(s)`;
  logger.ok(`HTTP probing: ${detail}`);

  ctx.data.live = live;
  ctx.data.statusBuckets = statusBuckets;

  return {
    detail,
    counts: { live: live.length, probed: live.length },
  };
}

module.exports = { name: 'httpx', run, probeUrls, toRecord };
