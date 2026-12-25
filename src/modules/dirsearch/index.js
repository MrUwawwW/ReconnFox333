'use strict';

const { runCmd } = require('../../utils/run');
const fsx = require('../../utils/fsx');
const { normalizeUrl, dedupe, urlInScope } = require('../../utils/url');

function safeFileName(url, index) {
  try {
    const u = new URL(url);
    return `${String(index).padStart(2, '0')}_${fsx.safeName(u.host + u.pathname)}`;
  } catch (_) {
    return `${String(index).padStart(2, '0')}_target`;
  }
}

function collectResultObjects(value, out, depth = 0) {
  if (depth > 6 || value == null) return;
  if (Array.isArray(value)) {
    for (const item of value) collectResultObjects(item, out, depth + 1);
    return;
  }
  if (typeof value !== 'object') return;
  const hasTarget =
    Object.prototype.hasOwnProperty.call(value, 'path') ||
    Object.prototype.hasOwnProperty.call(value, 'url');
  const hasStatus =
    Object.prototype.hasOwnProperty.call(value, 'status') ||
    Object.prototype.hasOwnProperty.call(value, 'status_code');
  if (hasTarget && hasStatus) {
    out.push(value);
    return;
  }
  for (const child of Object.values(value)) {
    collectResultObjects(child, out, depth + 1);
  }
}

function normalizeFinding(raw, target) {
  const pathValue = raw.path || raw.url || '';
  const statusValue = raw.status != null ? raw.status : raw.status_code;
  const status = Number(statusValue);
  let url = pathValue;
  if (!/^https?:\/\//i.test(url)) {
    try {
      const base = new URL(target);
      url = new URL(pathValue, base.origin).toString();
    } catch (_) {
      url = pathValue;
    }
  }
  const size =
    raw['content-length'] != null
      ? raw['content-length']
      : raw.contentLength != null
        ? raw.contentLength
        : raw.size;
  const redirect = raw.redirect || raw.redirect_url || raw['redirect-url'] || raw.location || '';
  return {
    path: pathValue,
    url,
    status: Number.isFinite(status) ? status : null,
    status_code: Number.isFinite(status) ? status : null,
    size: size != null && Number.isFinite(Number(size)) ? Number(size) : null,
    type: raw['content-type'] || raw.contentType || raw.type || '',
    redirect,
    redirect_url: redirect || null,
  };
}

function parseDirsearchReport(text, target) {
  let data = null;
  try {
    data = JSON.parse(text);
  } catch (_) {
    data = null;
  }
  if (!data) return [];
  const raw = [];
  collectResultObjects(data, raw);
  return raw.map((r) => normalizeFinding(r, target));
}

function parseDirsearchStdout(text, target) {
  const findings = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const clean = line.replace(/\x1b\[[0-9;]*m/g, '');
    const m = clean.match(/^\s*(?:\[[^\]]+\]\s*)?(\d{3})\b(.*)$/);
    if (!m) continue;
    const rest = m[2];
    const pathMatch = rest.match(/(https?:\/\/\S+|\/\S+)/);
    if (!pathMatch) continue;
    const status = Number(m[1]);
    const pathValue = pathMatch[1];
    const url = /^https?:\/\//i.test(pathValue)
      ? pathValue
      : target.replace(/\/$/, '') + (pathValue.startsWith('/') ? pathValue : `/${pathValue}`);
    const sizeMatch = rest.match(/\b(\d+(?:\.\d+)?\s*[KMG]?B)\b/i);
    findings.push({
      path: pathValue,
      url,
      status,
      status_code: status,
      size: sizeMatch ? sizeMatch[1] : null,
      type: '',
      redirect: '',
      redirect_url: null,
    });
  }
  return findings;
}

function isOptionError(result) {
  const text = `${result.stderr || ''}\n${result.stdout || ''}`;
  return /unrecognized|unknown option|no such option|invalid option|error:.*(?:-O|--format)/i.test(text);
}

async function runDirsearchCommand(tool, baseArgs, outFile, cwd, timeout) {
  const modernArgs = [...baseArgs, '-O', 'json', '-o', outFile, '-q', '--no-color'];
  fsx.remove(outFile);
  const modern = await runCmd([...tool.cmd, ...modernArgs], { cwd, timeout });
  if (modern.code === 0 || fsx.exists(outFile) || !isOptionError(modern)) {
    return { result: modern, modern: true };
  }

  fsx.remove(outFile);
  const legacyArgs = [...baseArgs, '--format', 'json', '-o', outFile, '-q'];
  const legacy = await runCmd([...tool.cmd, ...legacyArgs], { cwd, timeout });
  return { result: legacy, modern: false };
}

async function run(ctx) {
  const { ws, logger } = ctx;
  ctx.data = ctx.data || {};
  const tool = ctx.tools.dirsearch;

  if (!tool || !tool.available) {
    logger.warn('dirsearch not found - skipping content discovery');
    ctx.data.dirs = [];
    return { skipped: true, detail: 'dirsearch not installed', counts: { dirs: 0 } };
  }

  const d = ctx.config.defaults;
  let targets = [];
  if (Array.isArray(ctx.options.dirsHosts) && ctx.options.dirsHosts.length) {
    const supplied = dedupe(ctx.options.dirsHosts.map(normalizeUrl).filter(Boolean));
    targets = supplied.filter((url) => urlInScope(url, ctx.domain, 'subs', ctx.exclude));
    if (targets.length < supplied.length) {
      logger.warn('Ignoring dirsearch targets outside the target domain');
    }
  } else {
    const limit = ctx.options.dirsLimit || d.dirsLimit;
    const live = ws
      .readLines('live.txt')
      .filter((url) => urlInScope(url, ctx.domain, 'subs', ctx.exclude));
    targets = dedupe(live).slice(0, Math.max(1, limit));
  }

  if (targets.length === 0) {
    logger.warn('No live hosts available for directory discovery');
    ctx.data.dirs = [];
    return { skipped: true, detail: 'no targets', counts: { dirs: 0 } };
  }

  const threads = ctx.options.dirsThreads || d.dirsThreads;
  const httpTimeout = ctx.options.dirsTimeout || d.dirsTimeout;
  const timeout = (ctx.options.timeout || d.timeout) * 1000;

  fsx.ensureDir(ws.raw('dirs'));

  const perHost = [];
  const allFindings = [];
  let total = 0;

  for (let i = 0; i < targets.length; i += 1) {
    const target = targets[i];
    const name = safeFileName(target, i);
    const outFile = ws.raw('dirs', `${name}.json`);

    const baseArgs = [
      '-u',
      target,
      '-e',
      d.dirsExtensions,
      '-t',
      String(threads),
      '--timeout',
      String(httpTimeout),
      '--exclude-status',
      d.dirsExcludeStatus,
      ...(d.dirsearchExtraArgs || []),
    ];

    logger.info(`dirsearch [${i + 1}/${targets.length}]: ${tool.cmd.join(' ')} ${baseArgs.join(' ')}`);

    const { result } = await runDirsearchCommand(tool, baseArgs, outFile, ws.dir, timeout);
    if (result.timedOut) {
      logger.warn(`dirsearch timed out on ${target}`);
    } else if (result.code !== 0 && result.error) {
      logger.warn(`dirsearch error on ${target}: ${result.error.message}`);
    }

    let findings = [];
    if (fsx.exists(outFile)) {
      findings = parseDirsearchReport(fsx.readText(outFile), target);
    }
    if (findings.length === 0) {
      findings = parseDirsearchStdout(result.stdout, target);
    }

    const seen = new Set();
    const unique = [];
    for (const f of findings) {
      const key = `${f.url}|${f.status_code}`;
      if (seen.has(key)) continue;
      seen.add(key);
      unique.push(f);
    }

    fsx.writeLines(
      ws.raw('dirs', `${name}.txt`),
      unique.map((f) => `[${f.status_code == null ? '---' : f.status_code}] ${f.url}`)
    );

    total += unique.length;
    allFindings.push(...unique.map((f) => ({ host: safeFileName(target, i), target, ...f })));
    perHost.push({ target, count: unique.length, findings: unique });
    logger.info(`dirsearch: ${unique.length} finding(s) on ${target}`);
  }

  ws.writeJson('dirs.json', perHost);
  ws.writeJson('dirs-flat.json', allFindings);

  const detail = `${total} directory/file finding(s) across ${targets.length} host(s)`;
  logger.ok(`Content discovery: ${detail}`);

  ctx.data.dirs = allFindings;

  return {
    detail,
    counts: { dirs: total },
  };
}

module.exports = { name: 'dirsearch', run };
