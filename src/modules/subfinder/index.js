'use strict';

const { runCmd } = require('../../utils/run');
const fsx = require('../../utils/fsx');
const { fetchUrl } = require('../../utils/http');
const { normalizeHost, dedupe } = require('../../utils/url');

function readToolOutput(result, filePath) {
  const fromFile = fsx.exists(filePath) ? fsx.readLines(filePath) : [];
  const fromStdout = String(result.stdout || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  return fromFile.concat(fromStdout);
}

async function runSubdomainTool(ctx, name, buildArgs, rawFile) {
  const tool = ctx.tools[name];
  if (!tool || !tool.available) {
    ctx.logger.warn(`${name} not found - skipping`);
    return { tool: name, found: [], ok: false, missing: true };
  }

  const timeout = (ctx.options.timeout || ctx.config.defaults.timeout) * 1000;
  const outFile = ctx.ws.raw(rawFile);
  const argv = [...tool.cmd, ...buildArgs(outFile)];
  ctx.logger.info(`${name}: ${argv.join(' ')}`);
  fsx.remove(outFile);

  let result = await runCmd(argv, { cwd: ctx.ws.dir, timeout });
  if (result.code !== 0 && !result.timedOut) {
    const minimal = [...tool.cmd, ...buildArgs(null)];
    ctx.logger.debug(`${name} exited ${result.code}; retrying minimal args`);
    result = await runCmd(minimal, { cwd: ctx.ws.dir, timeout });
  }

  if (result.timedOut) {
    ctx.logger.warn(`${name} timed out after ${ctx.options.timeout}s`);
  } else if (result.code !== 0 && result.error) {
    ctx.logger.warn(`${name} error: ${result.error.message}`);
  }

  const found = readToolOutput(result, outFile);
  ctx.logger.info(`${name}: ${found.length} raw results`);
  return { tool: name, found, ok: result.code === 0, timedOut: result.timedOut };
}

async function runCrtSh(ctx) {
  const domain = normalizeHost(ctx.domain);
  if (!domain) return [];
  const url = `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`;
  ctx.logger.info('crt.sh fallback: querying certificate transparency logs');
  let response;
  try {
    response = await fetchUrl(url, {
      timeoutMs: 15000,
      maxRedirects: 2,
      maxBytes: 8 * 1024 * 1024,
      headers: {
        Accept: 'application/json',
        'User-Agent': 'Mozilla/5.0 (compatible; ReconnFox333/1.0)',
      },
    });
  } catch (err) {
    ctx.logger.debug(`crt.sh fallback failed: ${err.message}`);
    return [];
  }
  if (response.error || !response.body || response.status_code >= 400) {
    ctx.logger.debug(
      `crt.sh fallback failed (${response.status_code || response.error || 'empty response'})`
    );
    return [];
  }
  let data = null;
  try {
    data = JSON.parse(response.body);
  } catch (err) {
    ctx.logger.debug(`crt.sh JSON parse failed: ${err.message}`);
    return [];
  }
  if (!Array.isArray(data)) return [];
  const names = [];
  for (const row of data) {
    for (const value of [row && row.common_name, row && row.name_value]) {
      if (!value) continue;
      for (const part of String(value).split(/[\s,]+/)) {
        const host = normalizeHost(part);
        if (host) names.push(host);
      }
    }
  }
  return dedupe(names);
}

async function run(ctx) {
  const { domain, ws, logger } = ctx;
  ctx.data = ctx.data || {};

  const subfinder = await runSubdomainTool(
    ctx,
    'subfinder',
    (outFile) => {
      const args = ['-d', domain, '-silent'];
      if (outFile) args.push('-o', outFile);
      args.push('-all');
      return args;
    },
    'subfinder.txt'
  );

  const assetfinder = await runSubdomainTool(
    ctx,
    'assetfinder',
    () => ['--subs-only', domain],
    'assetfinder.txt'
  );

  if (assetfinder.ok) {
    fsx.writeLines(ws.raw('assetfinder.txt'), assetfinder.found);
  }

  const byTool = {};
  const merged = new Set();

  const root = normalizeHost(domain);
  for (const record of [subfinder, assetfinder]) {
    let count = 0;
    for (const raw of record.found) {
      const host = normalizeHost(raw);
      if (!host) continue;
      if (host !== root && !host.endsWith(`.${root}`)) continue;
      merged.add(host);
      count += 1;
    }
    byTool[record.tool] = count;
  }

  if (subfinder.ok) {
    fsx.writeLines(ws.raw('subfinder.txt'), subfinder.found);
  }

  let crtshUsed = false;
  if (merged.size === 0) {
    const crtsh = await runCrtSh(ctx);
    let count = 0;
    for (const raw of crtsh) {
      const host = normalizeHost(raw);
      if (!host) continue;
      if (host !== root && !host.endsWith(`.${root}`)) continue;
      merged.add(host);
      count += 1;
    }
    byTool.crtsh = count;
    crtshUsed = count > 0;
    if (crtsh.length) {
      fsx.writeLines(ws.raw('crtsh.txt'), crtsh);
      ws.writeJson('crtsh.json', crtsh);
    }
  }

  let hosts = Array.from(merged);
  if (ctx.exclude) {
    hosts = hosts.filter((h) => !ctx.exclude.test(h));
  }
  hosts.sort();

  ws.writeLines('subdomains.txt', hosts);
  ws.writeJson(
    'subdomains.json',
    hosts.map((host) => ({ host, status_code: null, redirect_url: null }))
  );

  const noTools = subfinder.missing && assetfinder.missing && hosts.length === 0;
  const sources = [
    `subfinder ${byTool.subfinder || 0}`,
    `assetfinder ${byTool.assetfinder || 0}`,
  ];
  if (crtshUsed) sources.push(`crt.sh ${byTool.crtsh || 0}`);
  const detail = noTools
    ? 'no subdomain tools available'
    : `${hosts.length} unique subdomains (${sources.join(', ')})`;

  logger.ok(`Subdomain enumeration: ${detail}`);

  ctx.data.subdomains = hosts;
  ctx.data.byTool = byTool;

  return {
    skipped: noTools,
    detail,
    counts: { subdomains: hosts.length },
  };
}

module.exports = { name: 'subfinder', run };
