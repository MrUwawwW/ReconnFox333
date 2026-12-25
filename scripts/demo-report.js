#!/usr/bin/env node
'use strict';

const { loadConfig } = require('../src/config/config');
const { createWorkspace } = require('../src/workspace');
const { generateReport } = require('../src/report');
const { detectTools } = require('../src/tools');
const { Logger } = require('../src/logger');

const domain = 'demo.reconfox333.local';
const config = loadConfig(process.cwd()).config;
const ws = createWorkspace({ domain, baseDir: config.outputDir || 'output', name: 'demo' });

const subdomains = [
  'demo.reconfox333.local',
  'www.demo.reconfox333.local',
  'api.demo.reconfox333.local',
  'admin.demo.reconfox333.local',
  'dev.demo.reconfox333.local',
  'staging.demo.reconfox333.local',
  'cdn.demo.reconfox333.local',
  'blog.demo.reconfox333.local',
  'mail.demo.reconfox333.local',
  'vpn.demo.reconfox333.local',
];

const live = subdomains.map((host, i) => ({
  host,
  url: `https://${host}`,
  status_code: [200, 200, 401, 403, 200, 502, 200, 301, 200, 404][i],
  redirect_url: i === 7 ? 'https://www.demo.reconfox333.local/' : null,
  title: [
    'ReconnFox333 - Demo',
    'Demo Portal',
    'API Gateway',
    'Admin Console',
    'Development',
    'Staging',
    'Static CDN',
    'Blog',
    'Webmail',
    'VPN Portal',
  ][i],
  tech: [['Nginx', 'React'], ['Nginx'], ['Express', 'Node.js'], ['Django', 'Python'], ['Vite'], ['Nginx'], ['Cloudflare'], ['WordPress'], ['Roundcube'], ['OpenVPN']][i],
}));

const crawled = [
  'https://www.demo.reconfox333.local/',
  'https://www.demo.reconfox333.local/login?redirect=/dashboard',
  'https://www.demo.reconfox333.local/api/v1/search?q=test&page=1',
  'https://www.demo.reconfox333.local/assets/app.js',
  'https://api.demo.reconfox333.local/v1/users?id=1',
  'https://api.demo.reconfox333.local/v1/orders?status=pending&limit=50',
  'https://blog.demo.reconfox333.local/wp-json/wp/v2/posts',
  'https://admin.demo.reconfox333.local/dashboard',
  'https://cdn.demo.reconfox333.local/lib/jquery.min.js',
  'https://www.demo.reconfox333.local/robots.txt',
].map((url, i) => ({
  url,
  status_code: [200, 200, 200, 200, 401, 401, 200, 403, 200, 200][i],
  redirect_url: null,
}));

const sensitive = [
  { url: 'https://www.demo.reconfox333.local/login?redirect=/dashboard', status_code: 200, category: 'Open Redirect', match: 'redirect=/dashboard', confidence: 69 },
  { url: 'https://api.demo.reconfox333.local/v1/users?id=1', status_code: 401, category: 'IDOR', match: 'id=1', confidence: 35 },
  { url: 'https://api.demo.reconfox333.local/v1/orders?status=pending&limit=50', status_code: 401, category: 'IDOR', match: 'limit=50', confidence: 40 },
  { url: 'https://www.demo.reconfox333.local/.env', status_code: 200, category: 'Files', match: '/.env', confidence: 97 },
  { url: 'https://www.demo.reconfox333.local/backup.sql', status_code: 200, category: 'Files', match: '/backup.sql', confidence: 92 },
].map((item) => ({
  ...item,
  manual_test: `curl -i -s -k -L --max-time 15 "${item.url}"`,
}));

const dirs = [
  {
    target: 'https://www.demo.reconfox333.local',
    count: 5,
    findings: [
      { path: '/admin/', url: 'https://www.demo.reconfox333.local/admin/', status_code: 403, size: 512, type: 'text/html' },
      { path: '/backup.zip', url: 'https://www.demo.reconfox333.local/backup.zip', status_code: 200, size: 24576, type: 'application/zip' },
      { path: '/.env', url: 'https://www.demo.reconfox333.local/.env', status_code: 200, size: 128, type: 'text/plain' },
      { path: '/api/', url: 'https://www.demo.reconfox333.local/api/', status_code: 401, size: 64, type: 'application/json' },
      { path: '/server-status', url: 'https://www.demo.reconfox333.local/server-status', status_code: 200, size: 3200, type: 'text/html' },
    ],
  },
  {
    target: 'https://api.demo.reconfox333.local',
    count: 2,
    findings: [
      { path: '/v1/users', url: 'https://api.demo.reconfox333.local/v1/users', status_code: 401, size: 80, type: 'application/json' },
      { path: '/swagger.json', url: 'https://api.demo.reconfox333.local/swagger.json', status_code: 200, size: 4210, type: 'application/json' },
    ],
  },
];

const now = new Date();
const startedAt = new Date(now.getTime() - 187000).toISOString();
const stages = {
  subfinder: { key: 'subfinder', name: 'Subdomains', status: 'completed', detail: '10 unique subdomains (subfinder 9, assetfinder 7)', counts: { subdomains: 10 }, durationMs: 41200 },
  httpx: { key: 'httpx', name: 'HTTP Probe', status: 'completed', detail: '10 live HTTP service(s) from 11 target(s)', counts: { live: 10, probed: 10 }, durationMs: 19800 },
  katana: { key: 'katana', name: 'URL Harvesting', status: 'completed', detail: '10 in-scope URL(s) from katana 8, gau 6, waybackurls 4', counts: { crawled: 10, allUrls: 10 }, durationMs: 24600 },
  dirsearch: { key: 'dirsearch', name: 'Content Discovery', status: 'completed', detail: '7 directory/file finding(s) across 2 host(s)', counts: { dirs: 7 }, durationMs: 39800 },
  grep_sensitive: { key: 'grep_sensitive', name: 'Sensitive Grep', status: 'completed', detail: '5 sensitive finding(s), avg confidence 67%, from 10 URL(s)', counts: { sensitive: 5, scanned: 10, confidence: 67 }, durationMs: 6200 },
  export_txt: { key: 'export_txt', name: 'TXT Export', status: 'completed', detail: '4 export file(s)', counts: { exports: 4 }, durationMs: 120 },
};

const state = {
  version: 1,
  domain,
  startedAt,
  finishedAt: now.toISOString(),
  stages,
  summary: {
    subdomains: 10,
    probed: 10,
    live: 10,
    crawled: 10,
    sensitive: 5,
    dirs: 7,
    exports: 4,
  },
};

ws.writeLines('subdomains.txt', subdomains);
ws.writeJson('subdomains.json', subdomains.map((host) => {
  const probed = live.find((item) => item.host === host);
  return { host, status_code: probed ? probed.status_code : null, redirect_url: probed ? probed.redirect_url : null };
}));
ws.writeLines('targets.txt', subdomains);
ws.writeJson('live.json', live);
ws.writeLines('live.txt', live.map((item) => `[${item.status_code}] ${item.url}`));
ws.writeJson('crawled.json', crawled);
ws.writeLines('crawled.txt', crawled.map((item) => `[${item.status_code}] ${item.url}`));
ws.writeLines('all-urls.txt', crawled.map((item) => item.url));
ws.writeJson('dirs.json', dirs);
ws.writeJson('dirs-flat.json', dirs.flatMap((host) => host.findings));
ws.writeJson('sensitive_findings.json', sensitive);
  ws.writeLines(
    'sensitive_findings.txt',
    sensitive.map((item) => `[${item.status_code}] [${item.confidence}%] [${item.category}] ${item.url} -> ${item.match}`)
  );
ws.writeJson('state.json', state);

const ctx = {
  domain,
  ws,
  config,
  tools: detectTools(config),
  logger: new Logger(),
  options: { urlScope: 'root', delay: config.defaults.delay, withCurl: config.defaults.withCurl },
  originalArgv: ['--demo-report'],
};

const { reportPath } = generateReport(ctx, state);
process.stdout.write(`Demo report: ${reportPath}\n`);
