'use strict';

const { fetchUrl, sleep, mapLimit } = require('../../utils/http');
const { probeUrls } = require('../httpx');
const {
  normalizeUrl,
  normalizeHost,
  dedupe,
  isExcludedMedia,
  urlInScope,
  statusSortValue,
} = require('../../utils/url');

const SEARCH_HOST_RE = /(^|\.)(bing\.com|bing\.net|duckduckgo\.com|google\.com|googleusercontent\.com|microsoft\.com|msn\.com)$/i;

const DORK_TEMPLATES = [
  { category: 'Files', query: 'site:{domain} ext:env' },
  { category: 'Files', query: 'site:{domain} ext:log' },
  { category: 'Logs', query: 'site:{domain} ext:log intext:"error" OR intext:"warning"' },
  { category: 'Files', query: 'site:{domain} ext:sql OR ext:sqlite OR ext:db' },
  { category: 'Files', query: 'site:{domain} ext:bak OR ext:old OR ext:backup' },
  { category: 'Files', query: 'site:{domain} ext:zip OR ext:tar.gz OR ext:gz' },
  { category: 'Files', query: 'site:{domain} inurl:backup OR inurl:dump OR inurl:old' },
  { category: 'Files', query: 'site:{domain} ext:pem OR ext:key OR ext:p12 OR ext:pfx' },
  { category: 'Files', query: 'site:{domain} intitle:"index of"' },
  { category: 'Files', query: 'site:{domain} inurl:swagger OR inurl:api-docs OR inurl:graphql' },
  { category: 'Logs', query: 'site:{domain} inurl:debug.log OR inurl:error.log OR inurl:access.log' },
  { category: 'Logs', query: 'site:{domain} intext:"stack trace" OR intext:"fatal error" OR intext:"SQLSTATE"' },
  { category: 'Secrets', query: 'site:{domain} ext:txt intext:"password" OR intext:"api_key"' },
  { category: 'Secrets', query: 'site:{domain} intext:"DB_PASSWORD" OR intext:"SECRET_KEY" OR intext:"access_token"' },
  { category: 'Auth', query: 'site:{domain} inurl:admin OR inurl:login OR inurl:dashboard' },
  { category: 'Config', query: 'site:{domain} ext:json inurl:config OR inurl:credentials' },
  { category: 'IDs', query: 'site:{domain} inurl:user OR inurl:account OR inurl:profile' },
  { category: 'Open Redirect', query: 'site:{domain} inurl:redirect= OR inurl:next= OR inurl:url=' },
  { category: 'XSS', query: 'site:{domain} inurl:q= OR inurl:search= OR inurl:s=' },
  { category: 'SQLi', query: 'site:{domain} inurl:id= OR inurl:cat= OR inurl:product=' },
  { category: 'Command Injection', query: 'site:{domain} inurl:cmd= OR inurl:exec= OR inurl:command=' },
  { category: 'CSRF', query: 'site:{domain} inurl:csrf OR inurl:token=' },
  { category: 'Broken Link Hijacking', query: 'site:{domain} inurl:out= OR inurl:away= OR inurl:link=' },
];

function searchLinks(query) {
  const q = encodeURIComponent(query);
  return {
    google: `https://www.google.com/search?q=${q}`,
    bing: `https://www.bing.com/search?q=${q}`,
    duckduckgo: `https://duckduckgo.com/?q=${q}`,
    brave: `https://search.brave.com/search?q=${q}`,
  };
}

function buildQueries(domain, extra = []) {
  const templates = DORK_TEMPLATES.map((item) => ({
    category: item.category,
    query: item.query.replace(/\{domain\}/g, domain),
  }));
  const extras = (extra || [])
    .map((item) => (typeof item === 'string' ? { category: 'Custom', query: item } : item))
    .filter((item) => item && item.query)
    .map((item) => ({
      category: item.category || 'Custom',
      query: String(item.query).replace(/\{domain\}/g, domain),
    }));
  return [...templates, ...extras].map((item) => ({
    ...item,
    links: searchLinks(item.query),
  }));
}

function limitQueries(queries, max) {
  if (!max || queries.length <= max) return queries.slice();
  const buckets = new Map();
  for (const item of queries) {
    if (!buckets.has(item.category)) buckets.set(item.category, []);
    buckets.get(item.category).push(item);
  }
  const lists = Array.from(buckets.values());
  const selected = [];
  for (let round = 0; selected.length < max; round += 1) {
    let added = false;
    for (const list of lists) {
      if (round < list.length) {
        selected.push(list[round]);
        added = true;
        if (selected.length >= max) break;
      }
    }
    if (!added) break;
  }
  return selected;
}

function decodeHtml(value) {
  return String(value || '')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>');
}

function decodeBase64Url(value) {
  const normalized = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  try {
    return Buffer.from(padded, 'base64').toString('utf8');
  } catch (_) {
    return '';
  }
}

function decodeBingLink(href) {
  const raw = decodeHtml(href);
  if (!/bing\.com\/ck\/a/i.test(raw)) return raw;
  try {
    const url = new URL(raw, 'https://www.bing.com');
    const encoded = url.searchParams.get('u');
    if (!encoded) return '';
    const target = encoded.startsWith('a1') ? decodeBase64Url(encoded.slice(2)) : '';
    return /^https?:\/\//i.test(target) ? target : '';
  } catch (_) {
    return '';
  }
}

function decodeDuckLink(href) {
  const raw = decodeHtml(href);
  if (!/uddg=/i.test(raw)) return raw;
  try {
    const url = new URL(raw, 'https://duckduckgo.com');
    return url.searchParams.get('uddg') || '';
  } catch (_) {
    return '';
  }
}

function extractResultUrls(engine, body, limit) {
  const urls = [];
  const seen = new Set();
  const raw = String(body || '');
  const candidates = [];
  const anchorRe = /<a\b[^>]*href=["']([^"']+)["'][^>]*>/gi;
  let match;
  while ((match = anchorRe.exec(raw))) candidates.push(match[1]);
  const markdownRe = /\]\((https?:\/\/[^)\s]+)\)/gi;
  while ((match = markdownRe.exec(raw))) candidates.push(match[1]);
  for (const href of candidates) {
    let target = href;
    if (engine === 'bing') target = decodeBingLink(href);
    else if (engine === 'duckduckgo') target = decodeDuckLink(href);
    if (!target || !/^https?:\/\//i.test(target)) continue;
    let host = '';
    try {
      host = new URL(target).hostname;
    } catch (_) {
      continue;
    }
    if (SEARCH_HOST_RE.test(host)) continue;
    if (seen.has(target)) continue;
    seen.add(target);
    urls.push(target);
    if (urls.length >= limit) break;
  }
  return urls;
}

function engineUrl(engine, query) {
  const encoded = encodeURIComponent(query);
  if (engine === 'bing') return `https://www.bing.com/search?q=${encoded}&count=30&setlang=en&cc=us`;
  if (engine === 'duckduckgo') return `https://r.jina.ai/http://duckduckgo.com/html/?q=${encoded}`;
  return '';
}

const DORK_CATEGORY_BASE = {
  Files: 62,
  Logs: 64,
  Secrets: 68,
  Config: 66,
  Auth: 58,
  IDs: 50,
  'Open Redirect': 56,
  XSS: 54,
  SQLi: 54,
  'Command Injection': 54,
  CSRF: 52,
  'Broken Link Hijacking': 46,
};

function clampScore(value) {
  return Math.max(0, Math.min(100, Math.round(value)));
}

function scoreDork(item) {
  let trueScore = DORK_CATEGORY_BASE[item.category] || 50;
  if (item.engine === 'duckduckgo') trueScore += 4;
  else if (item.engine === 'bing') trueScore += 2;
  const status = Number(item.status_code);
  if (status === 200) trueScore += 18;
  else if (status >= 200 && status < 300) trueScore += 12;
  else if (status >= 300 && status < 400) trueScore += 4;
  else if (status === 401 || status === 403) trueScore += 6;
  else if (status === 404 || status === 410) trueScore -= 35;
  else if (status >= 500) trueScore -= 12;
  else if (!Number.isFinite(status) || status <= 0) trueScore -= 6;

  let path = '';
  try {
    path = new URL(item.url).pathname;
  } catch (_) {
    path = '';
  }
  if (/\.(?:env|sql|db|sqlite|bak|old|log|zip|tar|gz|tgz|json|ya?ml|ini|conf|pem|key)$/i.test(path)) {
    trueScore += 6;
  }
  if (/[?&](?:redirect|url|next|return|callback|dest|target|cmd|exec|command|id|q|search)=/i.test(item.url)) {
    trueScore += 3;
  }

  trueScore = clampScore(trueScore);
  const falsePositiveScore = 100 - trueScore;
  let falseNegativeScore = 40;
  if (!Number.isFinite(status) || status <= 0) falseNegativeScore += 18;
  if (item.engine === 'bing') falseNegativeScore += 5;
  if (item.category === 'Broken Link Hijacking') falseNegativeScore += 18;
  falseNegativeScore = clampScore(falseNegativeScore);

  let verdict = 'likely-false';
  if (trueScore >= 85) verdict = 'likely-true';
  else if (trueScore >= 65) verdict = 'needs-review';
  else if (trueScore >= 45) verdict = 'weak';

  return { trueScore, falsePositiveScore, falseNegativeScore, verdict };
}

function manualLines(queries) {
  const lines = [];
  for (const item of queries) {
    lines.push(`[${item.category}] ${item.query}`);
    lines.push(`  Google: ${item.links.google}`);
    lines.push(`  Bing:   ${item.links.bing}`);
    lines.push(`  DDG:    ${item.links.duckduckgo}`);
    lines.push(`  Brave:  ${item.links.brave}`);
  }
  return lines;
}

async function searchOne(ctx, item, engines, timeoutMs, limit) {
  const { logger } = ctx;
  for (const engine of engines) {
    const url = engineUrl(engine, item.query);
    if (!url) continue;
    if (logger && typeof logger.live === 'function') {
      logger.live(`[+] Running: dorking | ${engine} | ${item.query}`.slice(0, 220));
    }
    const response = await fetchUrl(url, {
      timeoutMs,
      maxRedirects: 3,
      maxBytes: 2 * 1024 * 1024,
      headers: {
        'User-Agent':
          'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36',
        'Accept-Language': 'en-US,en;q=0.9',
      },
    });
    if (response.error || !response.body || response.status_code >= 400) {
      if (logger && typeof logger.debug === 'function') {
        logger.debug(`Dorking: ${engine} failed for "${item.query}" (${response.status_code || response.error || 'no body'})`);
      }
      continue;
    }
    const results = extractResultUrls(engine, response.body, limit);
    if (results.length) return results.map((resultUrl) => ({ resultUrl, engine }));
  }
  return [];
}

async function run(ctx) {
  const { ws, logger } = ctx;
  ctx.data = ctx.data || {};
  const d = ctx.config.defaults;
  const domain = normalizeHost(ctx.domain) || ctx.domain;
  const searchEnabled = d.dorkSearch !== false;
  const maxQueries = Math.max(1, Number(d.dorkMaxQueries) || 12);
  const maxResults = Math.max(1, Number(d.dorkResultsPerQuery) || 10);
  const maxUrls = Math.max(1, Number(d.dorkMaxUrls) || 250);
  const concurrency = Math.max(1, Math.min(Number(d.dorkConcurrency) || 2, 5));
  const delay = Math.max(0, Number(d.dorkDelay) || 900);
  const timeoutMs = Math.max(3, Math.min(Number(d.dorkTimeout) || 15, 60)) * 1000;
  const engines = Array.isArray(d.dorkEngines) && d.dorkEngines.length
    ? d.dorkEngines
    : ['duckduckgo', 'bing'];
  const scope = ctx.options.urlScope || d.urlScope;

  const generated = buildQueries(domain, d.dorkExtraQueries);
  const queries = limitQueries(generated, maxQueries);
  if (queries.length < generated.length) {
    logger.warn(`Dorking limited to ${maxQueries} of ${generated.length} queries (defaults.dorkMaxQueries)`);
  }

  ws.writeJson('dork-queries.json', queries);
  ws.writeLines('dork-queries.txt', manualLines(queries));

  if (!searchEnabled) {
    ws.writeJson('dork.json', []);
    ws.writeLines('dork-urls.txt', []);
    const detail = `${queries.length} dork queries generated (automated search disabled)`;
    logger.ok(`Dorking: ${detail}`);
    return { detail, counts: { queries: queries.length, urls: 0, results: 0 } };
  }

  const found = [];
  const seen = new Set();
  await mapLimit(queries, concurrency, async (item) => {
    await sleep(delay);
    const hits = await searchOne(ctx, item, engines, timeoutMs, maxResults);
    for (const hit of hits) {
      const url = normalizeUrl(hit.resultUrl);
      if (!url || isExcludedMedia(url)) continue;
      if (!urlInScope(url, domain, scope, ctx.exclude)) continue;
      if (seen.has(url)) continue;
      seen.add(url);
      if (found.length >= maxUrls) continue;
      found.push({
        url,
        category: item.category,
        query: item.query,
        engine: hit.engine,
        status_code: null,
        redirect_url: null,
      });
    }
    logger.info(`Dorking: ${item.category} -> ${hits.length} result(s) | ${item.query}`);
  });

  if (found.length) {
    const probed = await probeUrls(ctx, found.map((item) => item.url), {
      outBase: 'dork',
      max: maxUrls,
    });
    const byUrl = new Map(probed.map((record) => [record.url, record]));
    for (const item of found) {
      const record = byUrl.get(item.url);
      if (!record) continue;
      item.status_code = record.status_code;
      item.redirect_url = record.redirect_url || null;
    }
  }

  for (const item of found) {
    const scored = scoreDork(item);
    item.true_score = scored.trueScore;
    item.false_score = scored.falsePositiveScore;
    item.false_positive_score = scored.falsePositiveScore;
    item.false_negative_score = scored.falseNegativeScore;
    item.verdict = scored.verdict;
  }

  found.sort((a, b) => {
    if (b.true_score !== a.true_score) return b.true_score - a.true_score;
    const sa = statusSortValue(a.status_code);
    const sb = statusSortValue(b.status_code);
    if (sa !== sb) return sa - sb;
    return a.url.localeCompare(b.url);
  });

  ws.writeJson('dork.json', found);
  ws.writeLines('dork-urls.txt', found.map((item) => item.url));

  const byEngine = {};
  for (const item of found) byEngine[item.engine] = (byEngine[item.engine] || 0) + 1;
  const engineDetail = Object.entries(byEngine).map(([name, count]) => `${name} ${count}`).join(', ');
  const avgTrue = found.length
    ? Math.round(found.reduce((sum, item) => sum + item.true_score, 0) / found.length)
    : 0;
  const avgFalse = found.length
    ? Math.round(found.reduce((sum, item) => sum + item.false_score, 0) / found.length)
    : 0;
  const detail = `${queries.length} dork queries, ${found.length} in-scope URL(s), avg true ${avgTrue}% / FP ${avgFalse}%${engineDetail ? ` (${engineDetail})` : ''}`;
  logger.ok(`Dorking: ${detail}`);

  ctx.data.dorking = found;
  return {
    detail,
    counts: {
      queries: queries.length,
      urls: found.length,
      results: found.length,
      trueConfidence: avgTrue,
      falsePositive: avgFalse,
    },
  };
}

module.exports = {
  name: 'dorking',
  run,
  buildQueries,
  limitQueries,
  extractResultUrls,
  searchLinks,
  scoreDork,
};
