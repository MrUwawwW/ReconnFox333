#!/usr/bin/env node
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');

const { loadConfig, resolveLogoPath } = require('./src/config/config');
const { detectTools, TOOL_ORDER } = require('./src/tools');
const { normalizeTarget } = require('./src/cli');
const { STAGE_KEYS } = require('./src/pipeline');
const { killTree } = require('./src/utils/run');
const fsx = require('./src/utils/fsx');
const { version } = require('./package.json');
const colors = require('./src/colors');

const ROOT = __dirname;
const PID_FILE = path.join(ROOT, '.reconfox.pid');
const loaded = loadConfig(ROOT);
const config = loaded.config;
const OUTPUT_ROOT = path.isAbsolute(config.outputDir || '')
  ? config.outputDir
  : path.resolve(ROOT, config.outputDir || 'output');
fsx.ensureDir(OUTPUT_ROOT);
const PUBLIC_DIR = path.join(ROOT, 'web', 'public');
const CLI_PATH = path.join(ROOT, 'reconfox.js');
const LOGO_PATH = resolveLogoPath(config);
const HOST = '127.0.0.1';

function readPort() {
  const envPort = Number(process.env.PORT);
  if (Number.isFinite(envPort) && envPort > 0) return envPort;
  const idx = process.argv.indexOf('--port');
  if (idx !== -1) {
    const p = Number(process.argv[idx + 1]);
    if (Number.isFinite(p) && p > 0) return p;
  }
  return 3333;
}

const PORT = readPort();
const STARTED_AT = Date.now();

let tools = detectTools(config);
const scans = new Map();

const STATIC_FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/styles.css': ['styles.css', 'text/css; charset=utf-8'],
};

const ARTIFACT_ALLOW = new Set([
  'report.html',
  'summary.json',
  'state.json',
  'meta.json',
  'subdomains.txt',
  'targets.txt',
  'live.txt',
  'live.json',
  'subdomains.json',
  'crtsh.json',
  'crawl-sources.json',
  'crawled.json',
  'dork.json',
  'dork-urls.txt',
  'dork-queries.json',
  'dork-queries.txt',
  'sensitive_findings.json',
  'sensitive_findings.txt',
  'vuln_candidates.json',
  'vuln_candidates.txt',
  'exports.json',
  'crawled.txt',
  'all-urls.txt',
  'dirs.json',
  'dirs-flat.json',
  'logo.png',
]);

function artifactAllowed(name) {
  if (ARTIFACT_ALLOW.has(name)) return true;
  return /^exports\/[A-Za-z0-9._-]+$/.test(name);
}

const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.png': 'image/png',
  '.log': 'text/plain; charset=utf-8',
};

function safeName(name) {
  return fsx.safeName(name);
}

function newId() {
  return `${fsx.timestamp()}-${crypto.randomBytes(3).toString('hex')}`;
}

function workspaceFor(domain, id) {
  return path.join(OUTPUT_ROOT, safeName(domain), safeName(id));
}

function sendJson(res, code, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sendError(res, code, message) {
  sendJson(res, code, { error: message });
}

function readBody(req, limit = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let data = '';
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      data += chunk.toString();
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch (err) {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function tailLines(filePath, max = 400) {
  try {
    if (!fs.existsSync(filePath)) return [];
    const text = fs.readFileSync(filePath, 'utf8');
    const lines = text.split(/\r?\n/);
    return lines.slice(-max).filter(Boolean);
  } catch (_) {
    return [];
  }
}

function readWorkspaceState(workspace) {
  const state = fsx.readJson(path.join(workspace, 'state.json'), null) || {};
  const summary = fsx.readJson(path.join(workspace, 'summary.json'), null) || {};
  const meta = fsx.readJson(path.join(workspace, 'meta.json'), null) || {};
  const reportReady = fsx.exists(path.join(workspace, 'report.html'));
  return { state, summary, meta, reportReady };
}

function publicScan(scan, includeLogs) {
  const result = {
    id: scan.id,
    domain: scan.domain,
    workspace: scan.workspace,
    status: scan.status,
    createdAt: scan.createdAt,
    finishedAt: scan.finishedAt || null,
    durationMs: scan.durationMs || null,
    currentStage: scan.currentStage || null,
    options: scan.options,
    stats: scan.stats || {},
    stages: scan.stages || {},
    reportReady: Boolean(scan.reportReady),
    exitCode: scan.exitCode == null ? null : scan.exitCode,
    error: scan.error || null,
  };
  if (includeLogs) result.logs = (scan.logs || []).slice(-1000);
  return result;
}

function diskScanInfo(domainDir, id) {
  const workspace = path.join(domainDir, id);
  const metaPath = path.join(workspace, 'meta.json');
  if (!fsx.exists(metaPath)) return null;
  const { state, summary, meta, reportReady } = readWorkspaceState(workspace);
  const stageValues = Object.values(state.stages || {});
  const failed = stageValues.some((s) => s.status === 'failed');
  let status = 'completed';
  if (state.finishedAt) status = failed ? 'failed' : 'completed';
  else if (stageValues.length) status = 'stopped';
  if (!stageValues.length) status = 'unknown';

  return {
    id,
    domain: meta.domain || path.basename(domainDir),
    workspace,
    status,
    createdAt: meta.createdAt || null,
    finishedAt: state.finishedAt || null,
    durationMs: null,
    currentStage: null,
    options: meta.options || {},
    stats: state.summary || summary.stats || {},
    stages: state.stages || {},
    reportReady,
    exitCode: null,
    error: failed ? stageValues.find((s) => s.status === 'failed').error || null : null,
    logs: tailLines(path.join(workspace, 'logs', 'run.log'), 400),
  };
}

function loadDiskScans() {
  const out = [];
  let domainDirs = [];
  try {
    domainDirs = fs.readdirSync(OUTPUT_ROOT, { withFileTypes: true }).filter((d) => d.isDirectory());
  } catch (_) {
    return out;
  }
  for (const domainEntry of domainDirs) {
    const domainDir = path.join(OUTPUT_ROOT, domainEntry.name);
    let wsDirs = [];
    try {
      wsDirs = fs.readdirSync(domainDir, { withFileTypes: true }).filter((d) => d.isDirectory());
    } catch (_) {
      continue;
    }
    for (const wsEntry of wsDirs) {
      if (scans.has(wsEntry.name)) continue;
      const info = diskScanInfo(domainDir, wsEntry.name);
      if (info) out.push(info);
    }
  }
  return out;
}

function listScans() {
  const live = Array.from(scans.values()).map((s) => publicScan(s, false));
  const merged = live.concat(loadDiskScans());
  const seen = new Set();
  return merged
    .filter((s) => {
      if (seen.has(s.id)) return false;
      seen.add(s.id);
      return true;
    })
    .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
}

function findWorkspace(id) {
  if (scans.has(id)) return scans.get(id).workspace;
  let domainDirs = [];
  try {
    domainDirs = fs.readdirSync(OUTPUT_ROOT, { withFileTypes: true }).filter((d) => d.isDirectory());
  } catch (_) {
    return null;
  }
  for (const domainEntry of domainDirs) {
    const candidate = path.join(OUTPUT_ROOT, domainEntry.name, safeName(id));
    if (fsx.exists(path.join(candidate, 'meta.json'))) return candidate;
  }
  return null;
}

function getScanOrDisk(id) {
  if (scans.has(id)) return publicScan(scans.get(id), true);
  const workspace = findWorkspace(id);
  if (!workspace) return null;
  return diskScanInfo(path.dirname(workspace), path.basename(workspace));
}

function broadcast(scan, event) {
  const payload = `data: ${JSON.stringify(event)}\n\n`;
  for (const res of scan.clients) {
    try {
      res.write(payload);
    } catch (_) {
      scan.clients.delete(res);
    }
  }
}

function finishClients(scan, event) {
  if (event) broadcast(scan, event);
  for (const res of scan.clients) {
    try {
      res.end();
    } catch (_) {
      /* ignore */
    }
  }
  scan.clients.clear();
}

function buildArgs(domain, id, options) {
  const args = [CLI_PATH, '-d', domain, '-o', OUTPUT_ROOT, '-w', id, '--json'];
  if (options.stages && options.stages.length) args.push('--stages', options.stages.join(','));
  if (options.threads) args.push('--threads', String(options.threads));
  if (options.timeout) args.push('--timeout', String(options.timeout));
  if (options.httpTimeout) args.push('--http-timeout', String(options.httpTimeout));
  if (options.delay != null) args.push('--delay', String(options.delay));
  if (options.maxUrls) args.push('--max-urls', String(options.maxUrls));
  if (options.withCurl) args.push('--with-curl');
  if (options.urlScope) args.push('--url-scope', options.urlScope);
  if (options.dirsLimit) args.push('--dirs-limit', String(options.dirsLimit));
  if (options.dirsThreads) args.push('--dirs-threads', String(options.dirsThreads));
  if (options.exclude) args.push('--exclude', options.exclude);
  if (Array.isArray(options.dirsHosts) && options.dirsHosts.length) {
    args.push('--dirs-host', options.dirsHosts.join(','));
  }
  return args;
}

function startScan(domain, options) {
  const id = newId();
  const workspace = workspaceFor(domain, id);
  fsx.ensureDir(path.join(workspace, 'logs'));

  const scan = {
    id,
    domain,
    workspace,
    status: 'running',
    createdAt: new Date().toISOString(),
    finishedAt: null,
    durationMs: null,
    currentStage: null,
    options,
    stats: {},
    stages: {},
    reportReady: false,
    exitCode: null,
    error: null,
    logs: [],
    clients: new Set(),
    child: null,
    stopRequested: false,
    timer: null,
    logStream: null,
    stdout: '',
    stderrBuffer: '',
    lastStateJson: '',
  };

  scans.set(id, scan);

  const logFile = path.join(workspace, 'logs', 'run.log');
  scan.logStream = fs.createWriteStream(logFile, { flags: 'a' });
  scan.logStream.on('error', () => {
    scan.logStream = null;
  });

  const args = buildArgs(domain, id, options);
  const env = { ...process.env, NO_COLOR: '1', FORCE_COLOR: '0' };
  const child = spawn(process.execPath, args, {
    cwd: ROOT,
    env,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  scan.child = child;

  const pushLine = (line) => {
    if (!line) return;
    scan.logs.push(line);
    if (scan.logs.length > 4000) scan.logs.splice(0, scan.logs.length - 4000);
    const stageMatch = line.match(/\[(subfinder|httpx|katana|dorking|dirsearch|grep_sensitive|export_txt)\]/);
    if (stageMatch) scan.currentStage = stageMatch[1];
    if (scan.logStream && !scan.logStream.writableEnded) {
      try {
        scan.logStream.write(line + '\n');
      } catch (_) {
        scan.logStream = null;
      }
    }
    broadcast(scan, { type: 'log', line });
  };

  child.stdout.on('data', (chunk) => {
    scan.stdout += chunk.toString();
    if (scan.stdout.length > 50 * 1024 * 1024) scan.stdout = scan.stdout.slice(-10 * 1024 * 1024);
  });

  child.stderr.on('data', (chunk) => {
    scan.stderrBuffer += chunk.toString();
    const lines = scan.stderrBuffer.split(/\r?\n/);
    scan.stderrBuffer = lines.pop() || '';
    for (const line of lines) pushLine(line);
  });

  child.on('error', (err) => {
    scan.error = err.message;
    pushLine(`[server] failed to start: ${err.message}`);
  });

  const refreshState = () => {
    if (!fsx.exists(path.join(workspace, 'state.json'))) return;
    const { state, summary, reportReady } = readWorkspaceState(workspace);
    scan.stages = state.stages || scan.stages;
    scan.stats = state.summary || summary.stats || scan.stats;
    scan.reportReady = reportReady;
    const serialized = JSON.stringify({ stages: scan.stages, stats: scan.stats, reportReady: scan.reportReady, currentStage: scan.currentStage, status: scan.status });
    if (serialized !== scan.lastStateJson) {
      scan.lastStateJson = serialized;
      broadcast(scan, {
        type: 'state',
        scan: {
          id: scan.id,
          status: scan.status,
          currentStage: scan.currentStage,
          stages: scan.stages,
          stats: scan.stats,
          reportReady: scan.reportReady,
        },
      });
    }
  };

  scan.timer = setInterval(refreshState, 1500);
  setTimeout(refreshState, 800);

  child.on('close', (code, signal) => {
    if (scan.timer) clearInterval(scan.timer);
    if (scan.stderrBuffer) {
      pushLine(scan.stderrBuffer);
      scan.stderrBuffer = '';
    }

    const finished = new Date();
    scan.finishedAt = finished.toISOString();
    scan.durationMs = finished.getTime() - new Date(scan.createdAt).getTime();
    scan.exitCode = typeof code === 'number' ? code : null;

    let finalJson = null;
    try {
      finalJson = JSON.parse(scan.stdout.trim());
    } catch (_) {
      finalJson = null;
    }

    const { state, summary, reportReady } = readWorkspaceState(workspace);
    scan.stages = (finalJson && finalJson.stages) || state.stages || scan.stages;
    scan.stats = (finalJson && finalJson.stats) || state.summary || summary.stats || scan.stats;
    scan.reportReady = reportReady || Boolean(finalJson && finalJson.report);

    if (scan.stopRequested) scan.status = 'stopped';
    else if (code === 0 && !scan.error) scan.status = 'completed';
    else scan.status = 'failed';

    if (!scan.error && finalJson && Array.isArray(finalJson.failedStages) && finalJson.failedStages.length) {
      scan.error = `stage(s) failed: ${finalJson.failedStages.join(', ')}`;
    }
    if (scan.status === 'failed' && !scan.error) {
      scan.error = signal ? `terminated by ${signal}` : `exit code ${code}`;
    }

    pushLine(`[server] scan ${scan.status}${scan.error ? ': ' + scan.error : ''}`);
    if (scan.logStream) {
      try {
        scan.logStream.end();
      } catch (_) {
        /* ignore */
      }
    }
    finishClients(scan, {
      type: 'done',
      scan: publicScan(scan, false),
    });
  });

  return scan;
}

function stopScan(scan) {
  if (!scan || scan.status !== 'running' || !scan.child) return false;
  scan.stopRequested = true;
  pushStopLine(scan);
  killTree(scan.child);
  return true;
}

function pushStopLine(scan) {
  const line = '[server] stop requested - terminating processes';
  scan.logs.push(line);
  if (scan.logStream && !scan.logStream.writableEnded) {
    try {
      scan.logStream.write(line + '\n');
    } catch (_) {
      scan.logStream = null;
    }
  }
  broadcast(scan, { type: 'log', line });
}

function serveFile(res, filePath, contentType, downloadName) {
  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch (_) {
    return sendError(res, 404, 'File not found');
  }
  if (!stat.isFile()) return sendError(res, 404, 'File not found');
  const headers = {
    'Content-Type': contentType || 'application/octet-stream',
    'Content-Length': stat.size,
    'Cache-Control': 'no-store',
  };
  if (downloadName) headers['Content-Disposition'] = `attachment; filename="${downloadName}"`;
  res.writeHead(200, headers);
  fs.createReadStream(filePath).pipe(res);
  return undefined;
}

function handleStream(req, res, id) {
  const scan = scans.get(id);
  const headers = {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  };
  res.writeHead(200, headers);
  res.write('retry: 3000\n\n');

  const send = (obj) => {
    try {
      res.write(`data: ${JSON.stringify(obj)}\n\n`);
    } catch (_) {
      /* ignore */
    }
  };

  if (!scan) {
    const info = getScanOrDisk(id);
    if (!info) {
      send({ type: 'error', error: 'Scan not found' });
      res.end();
      return;
    }
    send({ type: 'backlog', lines: info.logs || [] });
    send({ type: 'status', scan: info });
    send({ type: 'done', scan: info });
    res.end();
    return;
  }

  scan.clients.add(res);
  send({ type: 'backlog', lines: scan.logs.slice(-600) });
  send({ type: 'status', scan: publicScan(scan, false) });
  if (scan.status !== 'running') {
    send({ type: 'done', scan: publicScan(scan, false) });
    res.end();
    scan.clients.delete(res);
    return;
  }

  const heartbeat = setInterval(() => {
    try {
      res.write(': ping\n\n');
    } catch (_) {
      /* ignore */
    }
  }, 15000);

  req.on('close', () => {
    clearInterval(heartbeat);
    scan.clients.delete(res);
  });
}

async function handleApi(req, res, url) {
  const pathname = url.pathname;
  const parts = pathname.split('/').filter(Boolean);

  if (pathname === '/api/health' && req.method === 'GET') {
    return sendJson(res, 200, {
      status: 'online',
      app: 'ReconnFox333',
      version,
      port: PORT,
      host: HOST,
      uptimeSeconds: Math.round((Date.now() - STARTED_AT) / 1000),
      node: process.version,
      platform: `${process.platform} ${process.arch}`,
      activeScans: Array.from(scans.values()).filter((s) => s.status === 'running').length,
    });
  }

  if (pathname === '/api/tools' && req.method === 'GET') {
    if (url.searchParams.get('refresh') === '1') tools = detectTools(config);
    return sendJson(res, 200, {
      tools: TOOL_ORDER.map((name) => ({
        name,
        available: tools[name].available,
        path: tools[name].path,
        install: tools[name].install,
        url: tools[name].url,
      })),
    });
  }

  if (pathname === '/api/scans' && req.method === 'GET') {
    return sendJson(res, 200, { scans: listScans() });
  }

  if (pathname === '/api/scans' && req.method === 'POST') {
    let body;
    try {
      body = await readBody(req);
    } catch (err) {
      return sendError(res, 400, err.message);
    }
    const domain = normalizeTarget(body.domain);
    if (!domain) return sendError(res, 400, 'A valid target domain is required');

    const requested = Array.isArray(body.stages) && body.stages.length ? body.stages : STAGE_KEYS;
    const stages = requested.filter((s) => STAGE_KEYS.includes(s));
    if (stages.length === 0) return sendError(res, 400, 'Select at least one stage');

    const clamp = (value, fallback, min, max) => {
      const n = Number(value);
      if (!Number.isFinite(n)) return fallback;
      return Math.min(max, Math.max(min, Math.round(n)));
    };

    const options = {
      stages,
      threads: clamp(body.threads, config.defaults.threads, 1, 500),
      httpTimeout: clamp(body.httpTimeout, config.defaults.httpTimeout, 1, 300),
      delay: clamp(body.delay, config.defaults.delay, 0, 60000),
      maxUrls: clamp(body.maxUrls, config.defaults.reportMaxUrls, 100, 1000000),
      withCurl: Boolean(body.withCurl),
      urlScope: body.urlScope === 'subs' ? 'subs' : 'root',
      dirsLimit: clamp(body.dirsLimit, config.defaults.dirsLimit, 1, 200),
      dirsThreads: clamp(body.dirsThreads, config.defaults.dirsThreads, 1, 500),
      dirsHosts: Array.isArray(body.dirsHosts) ? body.dirsHosts.filter(Boolean) : [],
      exclude: typeof body.exclude === 'string' ? body.exclude.trim() : '',
    };

    if (options.exclude) {
      try {
        new RegExp(options.exclude);
      } catch (err) {
        return sendError(res, 400, `Invalid exclude regex: ${err.message}`);
      }
    }

    const running = Array.from(scans.values()).find((s) => s.status === 'running' && s.domain === domain);
    if (running) {
      return sendJson(res, 409, {
        error: `A scan for ${domain} is already running`,
        id: running.id,
      });
    }

    try {
      const scan = startScan(domain, options);
      return sendJson(res, 202, {
        id: scan.id,
        workspace: scan.workspace,
        status: scan.status,
      });
    } catch (err) {
      return sendError(res, 500, `Could not start scan: ${err.message}`);
    }
  }

  if (parts[0] === 'api' && parts[1] === 'scans' && parts[2]) {
    const id = decodeURIComponent(parts[2]);
    const action = parts[3];

    if (!action && req.method === 'GET') {
      const info = getScanOrDisk(id);
      if (!info) return sendError(res, 404, 'Scan not found');
      return sendJson(res, 200, { scan: info });
    }

    if (action === 'stream' && req.method === 'GET') {
      return handleStream(req, res, id);
    }

    if (action === 'stop' && req.method === 'POST') {
      const scan = scans.get(id);
      if (!scan) return sendError(res, 404, 'Scan not found or not running');
      if (scan.status !== 'running') return sendError(res, 409, 'Scan is not running');
      const ok = stopScan(scan);
      return sendJson(res, ok ? 202 : 409, { ok, id });
    }

    if (action === 'report' && req.method === 'GET') {
      const workspace = findWorkspace(id);
      if (!workspace) return sendError(res, 404, 'Scan not found');
      const reportPath = path.join(workspace, 'report.html');
      if (!fsx.exists(reportPath)) return sendError(res, 404, 'Report not generated yet');
      return serveFile(res, reportPath, 'text/html; charset=utf-8');
    }

    if (action === 'artifact' && req.method === 'GET') {
      const name = url.searchParams.get('name') || '';
      const workspace = findWorkspace(id);
      if (!workspace) return sendError(res, 404, 'Scan not found');
      if (!artifactAllowed(name)) return sendError(res, 403, 'Artifact not allowed');
      const filePath = path.join(workspace, name);
      return serveFile(res, filePath, CONTENT_TYPES[path.extname(name)] || 'text/plain', path.basename(name));
    }

  }

  return sendError(res, 404, 'API route not found');
}

function handleArtifactPath(req, res, url) {
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts[0] !== 'api' || parts[1] !== 'scans' || !parts[2]) return false;
  const name = parts.slice(3).join('/');
  if (!name || name.includes('..')) return false;
  if (!artifactAllowed(name)) return false;
  const workspace = findWorkspace(decodeURIComponent(parts[2]));
  if (!workspace) return false;
  const filePath = path.join(workspace, name);
  if (!fsx.exists(filePath)) return false;
  serveFile(res, filePath, CONTENT_TYPES[path.extname(name)] || 'text/plain', path.basename(name));
  return true;
}

const server = http.createServer(async (req, res) => {
  let url;
  try {
    url = new URL(req.url, `http://${HOST}:${PORT}`);
  } catch (_) {
    return sendError(res, 400, 'Bad request');
  }

  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');

  try {
    if (req.method === 'GET' && handleArtifactPath(req, res, url)) {
      return undefined;
    }

    if (url.pathname.startsWith('/api/')) {
      return await handleApi(req, res, url);
    }

    if (url.pathname === '/logo.png') {
      if (LOGO_PATH) return serveFile(res, LOGO_PATH, 'image/png');
      return sendError(res, 404, 'Logo not found');
    }

    if (url.pathname === '/favicon.ico') {
      if (LOGO_PATH) return serveFile(res, LOGO_PATH, 'image/png');
      res.writeHead(204);
      return res.end();
    }

    const mapped = STATIC_FILES[url.pathname];
    if (mapped) {
      return serveFile(res, path.join(PUBLIC_DIR, mapped[0]), mapped[1]);
    }

    if (url.pathname === '/health') {
      return sendJson(res, 200, { status: 'online', version });
    }

    const indexPath = path.join(PUBLIC_DIR, 'index.html');
    if (fsx.exists(indexPath)) return serveFile(res, indexPath, 'text/html; charset=utf-8');
    return sendError(res, 404, 'Not found');
  } catch (err) {
    if (!res.headersSent) sendError(res, 500, err.message);
    else try { res.end(); } catch (_) { /* ignore */ }
  }
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    process.stderr.write(`Port ${PORT} is already in use. Stop the other server or use --port <other>.\n`);
  } else {
    process.stderr.write(`Server error: ${err.message}\n`);
  }
  process.exit(1);
});

function clearPidFile() {
  try {
    if (fs.readFileSync(PID_FILE, 'utf8').trim() === String(process.pid)) {
      fs.unlinkSync(PID_FILE);
    }
  } catch (_) {
    /* ignore */
  }
}

process.on('exit', clearPidFile);

server.listen(PORT, HOST, () => {
  try {
    fs.writeFileSync(PID_FILE, String(process.pid), 'ascii');
  } catch (_) {
    /* ignore */
  }
  const line = (s) => process.stdout.write(s + '\n');
  line('');
  line(colors.orangeBold('  ReconnFox333') + colors.dim('  local web console'));
  line('  ' + colors.dim('--------------------------------------------'));
  line('  URL      ' + colors.underline(`http://localhost:${PORT}`));
  line('  Bind     ' + HOST + ':' + PORT);
  line('  Output   ' + OUTPUT_ROOT);
  line('  Node     ' + process.version);
  line('  Tools    ' + TOOL_ORDER.map((n) => `${tools[n].available ? colors.green('+') : colors.red('-')}${n}`).join(' '));
  line('  ' + colors.dim('Press CTRL+C to stop (or run stop.bat).'));
  line('');
});

function shutdown(signal) {
  process.stdout.write(`\nReceived ${signal}, stopping server...\n`);
  for (const scan of scans.values()) {
    if (scan.status === 'running' && scan.child) {
      scan.stopRequested = true;
      killTree(scan.child);
    }
  }
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000).unref();
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));


