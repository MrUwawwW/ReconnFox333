'use strict';

const { runCmd } = require('../../utils/run');
const fsx = require('../../utils/fsx');
const { fetchUrl, mapLimit } = require('../../utils/http');
const {
  normalizeUrl,
  normalizeHost,
  dedupe,
  isExcludedMedia,
  urlInScope,
  statusSortValue,
} = require('../../utils/url');
const { probeUrls } = require('../httpx');

function splitLines(text) {
  return String(text || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function filterUrls(ctx, candidates, knownHosts) {
  const d = ctx.config.defaults;
  const scope = ctx.options.urlScope || d.urlScope;
  const valid = [];
  for (const candidate of candidates || []) {
    const url = normalizeUrl(candidate);
    if (!url || isExcludedMedia(url)) continue;
    if (!urlInScope(url, ctx.domain, scope, ctx.exclude)) continue;
    if (knownHosts && !knownHosts.has(normalizeHost(url))) continue;
    valid.push(url);
  }
  return dedupe(valid).sort();
}

function countDropped(ctx, candidates, knownHosts) {
  const d = ctx.config.defaults;
  const scope = ctx.options.urlScope || d.urlScope;
  const root = normalizeHost(ctx.domain);
  const result = { external: 0, outOfScope: 0, notKnown: 0, total: 0 };
  const unique = dedupe((candidates || []).map(normalizeUrl).filter(Boolean));
  for (const url of unique) {
    const host = normalizeHost(url);
    const underTarget = host && (host === root || host.endsWith(`.${root}`));
    if (!underTarget) {
      result.external += 1;
      result.total += 1;
      continue;
    }
    if (!urlInScope(url, ctx.domain, scope, ctx.exclude)) {
      result.outOfScope += 1;
      result.total += 1;
      continue;
    }
    if (knownHosts && !knownHosts.has(host)) {
      result.notKnown += 1;
      result.total += 1;
    }
  }
  return result;
}

function buildKnownHosts(ctx) {
  const d = ctx.config.defaults;
  const scope = ctx.options.urlScope || d.urlScope;
  const known = new Set();
  const add = (value) => {
    const host = normalizeHost(value);
    if (!host) return;
    if (!urlInScope(host, ctx.domain, scope, ctx.exclude)) return;
    known.add(host);
  };
  for (const record of ctx.ws.readJson('subdomains.json', []) || []) {
    add(record.host || record.url);
  }
  for (const record of ctx.ws.readJson('live.json', []) || []) {
    add(record.host || record.url || record.final_url);
  }
  for (const line of ctx.ws.readLines('live.txt')) add(line);
  for (const line of ctx.ws.readLines('targets.txt')) add(line);
  add(ctx.domain);
  add(`www.${normalizeHost(ctx.domain)}`);
  return known;
}

function harvestTimeout(ctx) {
  const d = ctx.config.defaults;
  const configured = (ctx.options.timeout || d.timeout) * 1000;
  const cap = (Number(d.harvestTimeout) || 300) * 1000;
  return Math.max(10000, Math.min(configured, cap));
}

function decodeXml(value) {
  return String(value || '')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_, code) => String.fromCharCode(Number(code)))
    .replace(/&#x([0-9a-f]+);/gi, (_, code) => String.fromCharCode(parseInt(code, 16)));
}

function parseRobotsSitemaps(body, origin) {
  const out = [];
  for (const line of splitLines(body)) {
    const match = line.match(/^\s*sitemap\s*:\s*(\S+)/i);
    if (!match) continue;
    try {
      out.push(new URL(match[1], origin).toString());
    } catch (_) {
      /* invalid sitemap directive */
    }
  }
  return out;
}

function parseSitemapLocations(body, base) {
  const out = [];
  const re = /<loc>\s*([^<]+?)\s*<\/loc>/gi;
  let match;
  while ((match = re.exec(String(body || '')))) {
    const value = decodeXml(match[1]).trim();
    if (!value) continue;
    try {
      out.push(new URL(value, base).toString());
    } catch (_) {
      /* invalid loc */
    }
  }
  return out;
}

async function harvestSitemaps(ctx, seeds, knownHosts = null) {
  const d = ctx.config.defaults;
  if (d.sitemapHarvest === false) return { urls: [], files: 0 };
  const scope = ctx.options.urlScope || d.urlScope;
  const maxHosts = Math.max(1, Number(d.sitemapMaxHosts) || 10);
  const maxFiles = Math.max(1, Number(d.sitemapMaxFiles) || 20);
  const timeoutMs = Math.max(
    1000,
    Math.min(Number(ctx.options.httpTimeout || d.httpTimeout) * 1000 || 10000, 15000)
  );
  const origins = dedupe(
    seeds
      .map((seed) => {
        try {
          return new URL(seed).origin;
        } catch (_) {
          return null;
        }
      })
      .filter(Boolean)
  ).slice(0, maxHosts);
  if (!origins.length) return { urls: [], files: 0 };

  const seen = new Set();
  const discovered = [];
  let files = 0;
  const fetchText = async (url, maxBytes) => {
    try {
      const response = await fetchUrl(url, {
        timeoutMs,
        maxRedirects: 2,
        maxBytes,
        headers: { Accept: 'text/plain, application/xml, text/xml, */*' },
      });
      if (response.error || !response.status_code || response.status_code >= 400) return '';
      return response.body || '';
    } catch (_) {
      return '';
    }
  };

  await mapLimit(origins, Math.min(3, origins.length), async (origin) => {
    const queue = [];
    const enqueue = (value) => {
      const url = normalizeUrl(value);
      if (!url || seen.has(url)) return;
      if (!urlInScope(url, ctx.domain, scope, ctx.exclude)) return;
      if (knownHosts && !knownHosts.has(normalizeHost(url))) return;
      if (!/\.xml(?:$|[?#])/i.test(url)) return;
      seen.add(url);
      queue.push(url);
    };

    const robots = await fetchText(`${origin}/robots.txt`, 256 * 1024);
    for (const sitemap of parseRobotsSitemaps(robots, origin)) enqueue(sitemap);
    enqueue(`${origin}/sitemap.xml`);

    while (queue.length && files < maxFiles) {
      const sitemapUrl = queue.shift();
      files += 1;
      const body = await fetchText(sitemapUrl, 2 * 1024 * 1024);
      if (!body) continue;
      for (const loc of parseSitemapLocations(body, sitemapUrl)) {
        if (/\.xml(?:$|[?#])/i.test(loc)) enqueue(loc);
        else discovered.push(loc);
      }
    }
  });

  return { urls: dedupe(discovered), files };
}

function extractHtmlLinks(body, baseUrl) {
  const out = [];
  const seen = new Set();
  const re = /\b(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'`=<>]+))/gi;
  let match;
  while ((match = re.exec(String(body || '')))) {
    const raw = decodeXml((match[1] || match[2] || match[3] || '').trim());
    if (!raw || raw.startsWith('#') || /^(?:javascript|mailto|tel|data):/i.test(raw)) continue;
    try {
      const url = new URL(raw, baseUrl).toString();
      if (!/^https?:/i.test(url) || seen.has(url)) continue;
      seen.add(url);
      out.push(url);
      if (out.length >= 5000) break;
    } catch (_) {
      /* invalid href/src/action */
    }
  }
  return out;
}

async function harvestNativeLinks(ctx, seeds, knownHosts = null) {
  const d = ctx.config.defaults;
  if (d.nativeCrawl === false) return { urls: [], pages: 0 };
  const maxPages = Math.max(1, Number(d.nativeCrawlMaxPages) || 10);
  const targets = dedupe(seeds).slice(0, maxPages);
  if (!targets.length) return { urls: [], pages: 0 };
  const timeoutMs = Math.max(
    1000,
    Math.min(Number(ctx.options.httpTimeout || d.httpTimeout) * 1000 || 10000, 15000)
  );
  const collected = [];
  await mapLimit(targets, Math.min(3, targets.length), async (seed) => {
    try {
      const response = await fetchUrl(seed, {
        timeoutMs,
        maxRedirects: 2,
        maxBytes: 512 * 1024,
        headers: { Accept: 'text/html, application/xhtml+xml, */*;q=0.5' },
      });
      if (
        response.error ||
        !response.status_code ||
        response.status_code >= 400 ||
        !response.body
      ) {
        return;
      }
      const type = String(response.content_type || '').toLowerCase();
      if (
        type &&
        !/html|xml/.test(type) &&
        !/<(?:a|link|script|form|img)\b/i.test(response.body)
      ) {
        return;
      }
      for (const link of extractHtmlLinks(response.body, response.final_url || seed)) {
        if (knownHosts && !knownHosts.has(normalizeHost(link))) continue;
        collected.push(link);
      }
    } catch (_) {
      /* skip page */
    }
  });
  return { urls: dedupe(collected), pages: targets.length };
}

async function runKatana(ctx, seeds) {
  const { ws, logger } = ctx;
  const d = ctx.config.defaults;
  const tool = ctx.tools.katana;
  if (!tool || !tool.available) {
    logger.debug('katana not found - skipping active crawl source');
    return [];
  }

  const seedsPath = ws.path('crawl-seeds.txt');
  ws.writeLines('crawl-seeds.txt', seeds);
  const depth = ctx.options.katanaDepth || d.katanaDepth;
  const threads = ctx.options.threads || d.threads;
  const httpTimeout = ctx.options.httpTimeout || d.httpTimeout;
  const timeout = (ctx.options.timeout || d.timeout) * 1000;
  const outFile = ws.raw('katana.txt');

  const args = [
    '-list',
    seedsPath,
    '-silent',
    '-d',
    String(depth),
    '-jc',
    '-kf',
    'all',
    '-c',
    String(threads),
    '-timeout',
    String(httpTimeout),
    '-o',
    outFile,
    ...(d.katanaExtraArgs || []),
  ];

  let streamBuffer = '';
  const onStdout = (chunk) => {
    streamBuffer += chunk;
    const lines = streamBuffer.split(/\r?\n/);
    streamBuffer = lines.pop() || '';
    for (const line of lines) {
      const url = normalizeUrl(line);
      if (url && ctx.logger && typeof ctx.logger.live === 'function') {
        ctx.logger.live(`[+] Running: katana | ${url}`);
      }
    }
  };

  const argv = [...tool.cmd, ...args];
  logger.info(`katana: ${argv.join(' ')}`);
  fsx.remove(outFile);
  const result = await runCmd(argv, { cwd: ws.dir, timeout, onStdout });

  if (result.timedOut) {
    logger.warn(`katana timed out after ${ctx.options.timeout}s`);
  } else if (result.code !== 0 && result.error) {
    logger.warn(`katana error: ${result.error.message}`);
  }

  const fromFile = fsx.exists(outFile) ? fsx.readLines(outFile) : [];
  const fromStdout = splitLines(result.stdout);
  return fromFile.length ? fromFile : fromStdout;
}

async function runGau(ctx) {
  const { ws, logger } = ctx;
  const d = ctx.config.defaults;
  const tool = ctx.tools.gau;
  if (!tool || !tool.available) {
    logger.debug('gau not found - skipping historical URL source');
    return [];
  }

  const scope = ctx.options.urlScope || d.urlScope;
  const outFile = ws.raw('gau.txt');
  const threads = Math.max(1, Math.min(Number(ctx.options.threads || d.threads) || 5, 10));
  const requestTimeout = Math.max(
    5,
    Math.min(Number(ctx.options.httpTimeout || d.httpTimeout) || 10, 30)
  );
  const args = [
    '--threads',
    String(threads),
    '--timeout',
    String(requestTimeout),
    '--o',
    outFile,
  ];
  if (scope !== 'root') args.push('--subs');
  args.push(ctx.domain);

  const argv = [...tool.cmd, ...args];
  logger.info(`gau: ${argv.join(' ')}`);
  fsx.remove(outFile);
  const result = await runCmd(argv, { cwd: ws.dir, timeout: harvestTimeout(ctx) });

  if (result.timedOut) {
    logger.warn('gau timed out while collecting historical URLs');
  } else if (result.code !== 0 && result.error) {
    logger.warn(`gau error: ${result.error.message}`);
  }

  const fromFile = fsx.exists(outFile) ? fsx.readLines(outFile) : [];
  const fromStdout = splitLines(result.stdout);
  return fromFile.length ? fromFile : fromStdout;
}

async function runWaybackurls(ctx) {
  const { ws, logger } = ctx;
  const d = ctx.config.defaults;
  const tool = ctx.tools.waybackurls;
  if (!tool || !tool.available) {
    logger.debug('waybackurls not found - skipping Wayback URL source');
    return [];
  }

  const scope = ctx.options.urlScope || d.urlScope;
  const args = scope === 'root' ? ['-no-subs'] : [];
  const argv = [...tool.cmd, ...args];
  logger.info(`waybackurls: ${argv.join(' ')}`);
  const result = await runCmd(argv, {
    cwd: ws.dir,
    timeout: harvestTimeout(ctx),
    stdin: `${ctx.domain}\n`,
  });

  if (result.timedOut) {
    logger.warn('waybackurls timed out while collecting historical URLs');
  } else if (result.code !== 0 && result.error) {
    logger.warn(`waybackurls error: ${result.error.message}`);
  }

  return splitLines(result.stdout);
}

async function run(ctx) {
  const { ws, logger, domain } = ctx;
  ctx.data = ctx.data || {};
  const d = ctx.config.defaults;
  const knownHosts = d.crawlKnownHostsOnly === true ? buildKnownHosts(ctx) : null;
  if (knownHosts) {
    logger.info(`URL harvesting restricted to ${knownHosts.size} known internal host(s)`);
  } else {
    logger.info('URL harvesting allows every in-scope internal host; external hosts are filtered');
  }

  let seeds = filterUrls(ctx, ws.readLines('live.txt'), knownHosts);
  if (seeds.length === 0) {
    seeds = filterUrls(ctx, [`https://${domain}`, `http://${domain}`], knownHosts);
    logger.warn('No in-scope live hosts found - crawling apex domain only');
  }

  const [rawKatana, rawGau, rawWayback, sitemapHarvest] = await Promise.all([
    runKatana(ctx, seeds),
    runGau(ctx),
    runWaybackurls(ctx),
    harvestSitemaps(ctx, seeds, knownHosts),
  ]);
  const rawSitemap = sitemapHarvest.urls;
  ws.writeRaw('sitemap.txt', rawSitemap);
  if (rawSitemap.length > 0) {
    logger.info(
      `sitemap: ${rawSitemap.length} URL(s) from ${sitemapHarvest.files} sitemap file(s)`
    );
  } else if (sitemapHarvest.files > 0) {
    logger.debug(`sitemap: checked ${sitemapHarvest.files} file(s), no URLs found`);
  }
  const filteredKatana = filterUrls(ctx, rawKatana, knownHosts);
  let nativeHarvest = { urls: [], pages: 0 };
  if (filteredKatana.length === 0) {
    nativeHarvest = await harvestNativeLinks(ctx, seeds, knownHosts);
    if (nativeHarvest.urls.length > 0) {
      logger.info(
        `native crawler fallback: ${nativeHarvest.urls.length} URL(s) from ${nativeHarvest.pages} page(s)`
      );
    }
  }
  const rawNative = nativeHarvest.urls;
  ws.writeRaw('native.txt', rawNative);
  const sourceUrls = {
    katana: filteredKatana,
    gau: filterUrls(ctx, rawGau, knownHosts),
    waybackurls: filterUrls(ctx, rawWayback, knownHosts),
    sitemap: filterUrls(ctx, rawSitemap, knownHosts),
    native: filterUrls(ctx, rawNative, knownHosts),
  };

  const merged = filterUrls(ctx, [
    ...sourceUrls.katana,
    ...sourceUrls.gau,
    ...sourceUrls.waybackurls,
    ...sourceUrls.sitemap,
    ...sourceUrls.native,
  ], knownHosts);

  const dropped = {
    katana: countDropped(ctx, rawKatana, knownHosts),
    gau: countDropped(ctx, rawGau, knownHosts),
    waybackurls: countDropped(ctx, rawWayback, knownHosts),
    sitemap: countDropped(ctx, rawSitemap, knownHosts),
    native: countDropped(ctx, rawNative, knownHosts),
  };
  const droppedBy = (key) =>
    Object.fromEntries(Object.entries(dropped).map(([name, info]) => [name, info[key]]));
  const externalDropped = droppedBy('external');
  const sourceDetail = `katana ${sourceUrls.katana.length}, gau ${sourceUrls.gau.length}, waybackurls ${sourceUrls.waybackurls.length}, sitemap ${sourceUrls.sitemap.length}, native ${sourceUrls.native.length}`;
  ws.writeJson('crawl-sources.json', {
    ...Object.fromEntries(
      Object.entries(sourceUrls).map(([name, urls]) => [name, urls.length])
    ),
    merged: merged.length,
    knownHosts: knownHosts ? knownHosts.size : null,
    externalDropped,
    outOfScopeDropped: droppedBy('outOfScope'),
    notKnownDropped: droppedBy('notKnown'),
    droppedTotal: Object.fromEntries(Object.entries(dropped).map(([name, info]) => [name, info.total])),
  });

  ws.writeLines('crawled.txt', merged);

  if (merged.length === 0) {
    logger.warn(`No in-scope URLs harvested (${sourceDetail})`);
    ws.writeJson('crawled.json', []);
    ws.writeLines('all-urls.txt', []);
    ctx.data.crawled = [];
    ctx.data.allUrls = [];
    return {
      skipped: true,
      detail: `no in-scope URLs (${sourceDetail})`,
      counts: { crawled: 0, allUrls: 0, sitemap: sourceUrls.sitemap.length, sitemapFiles: sitemapHarvest.files, native: sourceUrls.native.length },
    };
  }

  const probed = await probeUrls(ctx, merged, {
    outBase: 'crawled',
    max: Number(d.crawlMaxUrls) || 20000,
  });

  const crawled = probed
    .map((record) => ({
      url: record.url,
      status_code: record.status_code == null ? null : record.status_code,
      redirect_url: record.redirect_url || null,
    }))
    .sort((a, b) => {
      const sa = statusSortValue(a.status_code);
      const sb = statusSortValue(b.status_code);
      if (sa !== sb) return sa - sb;
      return a.url.localeCompare(b.url);
    });

  ws.writeJson('crawled.json', crawled);

  const all = filterUrls(ctx, [...ws.readLines('live.txt'), ...merged], knownHosts);
  ws.writeLines('all-urls.txt', all);

  const detail = `${crawled.length} in-scope URL(s) from ${sourceDetail}`;
  logger.ok(`URL harvesting: ${detail}`);

  ctx.data.crawled = crawled;
  ctx.data.allUrls = all;

  return {
    detail,
    counts: { crawled: crawled.length, allUrls: all.length, sitemap: sourceUrls.sitemap.length, sitemapFiles: sitemapHarvest.files, native: sourceUrls.native.length },
  };
}

module.exports = {
  name: 'katana',
  run,
  filterUrls,
  buildKnownHosts,
  harvestSitemaps,
  harvestNativeLinks,
  extractHtmlLinks,
};
