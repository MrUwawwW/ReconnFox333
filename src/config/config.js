'use strict';

const fs = require('fs');
const path = require('path');
const { readJson, exists } = require('../utils/fsx');

const PROJECT_ROOT = path.resolve(__dirname, '..', '..');
const OUTPUT_DIR = path.join(PROJECT_ROOT, 'output');
const DEFAULT_DELAY_MS = 200;

if (path.isAbsolute(OUTPUT_DIR)) {
  try {
    fs.mkdirSync(OUTPUT_DIR, { recursive: true });
  } catch (_) {
    /* output directory is created lazily when needed */
  }
}

const EXCLUDED_MEDIA_EXTENSIONS = [
  'jpg', 'jpeg', 'png', 'gif', 'bmp', 'svg', 'ico', 'webp', 'avif', 'tiff', 'tif', 'heic',
  'mp3', 'mp4', 'm4a', 'm4v', 'avi', 'mov', 'mkv', 'webm', 'wav', 'flac', 'ogg', 'aac',
  'woff', 'woff2', 'ttf', 'otf', 'eot',
  'pdf', 'zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz', 'exe', 'dll', 'bin', 'iso', 'dmg',
];

const SENSITIVE_KEYWORDS = {
  Auth: [
    'password', 'passwd', 'pwd', 'secret', 'api_key', 'apikey', 'access_token',
    'auth_token', 'authorization', 'bearer', 'jwt', 'session', 'sessionid', 'token', 'auth',
  ],
  XSS: ['xss', 'script', 'alert', 'onerror', 'onload', 'javascript', 'iframe', 'svg', 'prompt', 'confirm'],
  IDOR: [
    'id', 'user_id', 'userid', 'account_id', 'accountid', 'order_id', 'orderid',
    'uid', 'user', 'account', 'profile', 'admin', 'role', 'tenant', 'customer',
  ],
  SQLi: [
    'sqli', 'sql', 'select', 'union', 'order_by', 'orderby', 'where',
    'query', 'db', 'database', 'table', 'column', 'limit', 'offset',
  ],
  'Open Redirect': [
    'redirect', 'redirect_url', 'redirecturl', 'url', 'next', 'return',
    'returnurl', 'return_url', 'callback', 'continue', 'dest', 'destination',
    'redir', 'target', 'to', 'goto',
  ],
  'Command Injection': [
    'cmd', 'exec', 'execute', 'command', 'ping', 'shell', 'system', 'run',
    'process', 'eval', 'payload',
  ],
  CSRF: [
    'csrf', 'csrf_token', 'xsrf', 'xsrf_token', '_csrf', 'csrfmiddlewaretoken',
    'authenticity_token', '__requestverificationtoken',
  ],
  Files: [
    'file', 'filename', 'filepath', 'path', 'dir', 'directory', 'document',
    'download', 'upload', 'attachment', 'include', 'page', 'template', 'load', 'read', 'view',
  ],
  Logs: [
    'log', 'logs', 'debug', 'error', 'stacktrace', 'trace', 'access_log', 'error_log',
    'phpinfo', 'env', 'git', 'svn', 'backup', 'sql', 'bak', 'old', 'swp', 'ds_store', 'config',
  ],
};

const SENSITIVE_CONTENT_TYPES = [
  'text/',
  'application/json',
  'application/javascript',
  'application/x-javascript',
  'application/xml',
  'application/xhtml+xml',
  'application/x-www-form-urlencoded',
  'application/sql',
  'application/x-sql',
];

const DEFAULT_CONFIG = {
  outputDir: OUTPUT_DIR,
  logoPath: 'assets/logo-mark.png',
  tools: {
    subfinder: {
      cmd: ['subfinder'],
      install: 'go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest',
      url: 'https://github.com/projectdiscovery/subfinder',
    },
    assetfinder: {
      cmd: ['assetfinder'],
      install: 'go install github.com/tomnomnom/assetfinder@latest',
      url: 'https://github.com/tomnomnom/assetfinder',
    },
    httpx: {
      cmd: ['httpx'],
      install: 'go install github.com/projectdiscovery/httpx/cmd/httpx@latest',
      url: 'https://github.com/projectdiscovery/httpx',
    },
    katana: {
      cmd: ['katana'],
      install: 'go install github.com/projectdiscovery/katana/cmd/katana@latest',
      url: 'https://github.com/projectdiscovery/katana',
    },
    gau: {
      cmd: ['gau'],
      install: 'go install github.com/lc/gau/v2/cmd/gau@latest',
      url: 'https://github.com/lc/gau',
    },
    waybackurls: {
      cmd: ['waybackurls'],
      install: 'go install github.com/tomnomnom/waybackurls@latest',
      url: 'https://github.com/tomnomnom/waybackurls',
    },
    dirsearch: {
      cmd: ['dirsearch'],
      install: 'pip install dirsearch',
      url: 'https://github.com/maurosoria/dirsearch',
    },
  },
  defaults: {
    stages: ['subfinder', 'httpx', 'katana', 'dorking', 'dirsearch', 'grep_sensitive', 'export_txt'],
    threads: 40,
    timeout: 900,
    httpTimeout: 10,
    delay: DEFAULT_DELAY_MS,
    katanaDepth: 2,
    harvestTimeout: 300,
    crawlMaxUrls: 20000,
    crawlKnownHostsOnly: false,
    sitemapHarvest: true,
    sitemapMaxHosts: 10,
    sitemapMaxFiles: 20,
    nativeCrawl: true,
    nativeCrawlMaxPages: 10,
    dirsLimit: 3,
    dirsThreads: 20,
    dirsTimeout: 10,
    dirsExtensions: 'php,asp,aspx,jsp,html,htm,js,json,txt,xml,zip,tar,gz,bak,old,config,env,log,sql,db,yml,yaml',
    dirsExcludeStatus: '400,404,429',
    urlScope: 'root',
    reportMaxUrls: 20000,
    dorkSearch: true,
    dorkMaxQueries: 23,
    dorkResultsPerQuery: 10,
    dorkMaxUrls: 250,
    dorkConcurrency: 2,
    dorkDelay: 900,
    dorkTimeout: 15,
    dorkEngines: ['duckduckgo', 'bing'],
    dorkExtraQueries: [],
    grepMaxUrls: 5000,
    grepConcurrency: 5,
    grepTimeout: 5,
    grepMinConfidence: 45,
    grepSensitiveProbe: true,
    grepSensitiveProbeHosts: 3,
    withCurl: false,
    httpxExtraArgs: [],
    katanaExtraArgs: [],
    dirsearchExtraArgs: [],
  },
};

function isPlainObject(v) {
  return v && typeof v === 'object' && !Array.isArray(v);
}

function deepMerge(base, override) {
  const out = Array.isArray(base) ? base.slice() : { ...base };
  if (!isPlainObject(override)) return out;
  for (const [key, value] of Object.entries(override)) {
    if (isPlainObject(value) && isPlainObject(out[key])) {
      out[key] = deepMerge(out[key], value);
    } else {
      out[key] = value;
    }
  }
  return out;
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function loadConfig(cwd = process.cwd()) {
  const candidates = [];
  if (process.env.RECONFOX_CONFIG) {
    candidates.push(path.resolve(process.env.RECONFOX_CONFIG));
  }
  candidates.push(path.join(cwd, 'reconfox.config.json'));
  candidates.push(path.join(PROJECT_ROOT, 'reconfox.config.json'));

  let userPath = null;
  for (const candidate of candidates) {
    if (exists(candidate)) {
      userPath = candidate;
      break;
    }
  }

  const user = userPath ? readJson(userPath, {}) : {};
  return {
    config: deepMerge(clone(DEFAULT_CONFIG), user),
    userConfigPath: userPath,
    defaultConfigPath: path.join(__dirname, 'config.js'),
    projectRoot: PROJECT_ROOT,
  };
}

function resolveLogoPath(config) {
  const configured = (config && config.logoPath) || 'assets/logo.png';
  if (path.isAbsolute(configured)) {
    return exists(configured) ? configured : null;
  }
  const candidates = [
    path.join(PROJECT_ROOT, configured),
    path.join(process.cwd(), configured),
  ];
  for (const candidate of candidates) {
    if (exists(candidate)) return candidate;
  }
  return null;
}

module.exports = {
  PROJECT_ROOT,
  OUTPUT_DIR,
  DEFAULT_DELAY_MS,
  EXCLUDED_MEDIA_EXTENSIONS,
  SENSITIVE_KEYWORDS,
  SENSITIVE_CONTENT_TYPES,
  DEFAULT_CONFIG,
  DEFAULT_CONFIG_PATH: path.join(__dirname, 'config.js'),
  loadConfig,
  resolveLogoPath,
  deepMerge,
  clone,
};
