'use strict';

const { EXCLUDED_MEDIA_EXTENSIONS } = require('../config/config');

const HOST_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;
const MEDIA_SET = new Set(EXCLUDED_MEDIA_EXTENSIONS);

function normalizeHost(value) {
  if (!value) return null;
  let v = String(value).trim();
  if (!v) return null;
  v = v.replace(/^\*\./, '');
  if (/^https?:\/\//i.test(v) || v.includes('/')) {
    try {
      const url = new URL(/^https?:\/\//i.test(v) ? v : `http://${v}`);
      v = url.hostname;
    } catch (_) {
      v = v.split('/')[0];
    }
  }
  v = v.split(':')[0].replace(/\.$/, '').toLowerCase();
  if (!HOST_RE.test(v)) return null;
  return v;
}

function normalizeUrl(value) {
  if (!value) return null;
  let v = String(value).trim();
  if (!v) return null;
  if (!/^https?:\/\//i.test(v)) {
    if (/^\/\//.test(v)) v = 'https:' + v;
    else return null;
  }
  try {
    const url = new URL(v);
    if (!url.hostname) return null;
    return url.toString();
  } catch (_) {
    return null;
  }
}

function parseJsonLines(text) {
  const out = [];
  if (!text) return out;
  for (const line of String(text).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed[0] !== '{') continue;
    try {
      out.push(JSON.parse(trimmed));
    } catch (_) {
      /* skip malformed line */
    }
  }
  return out;
}

function extensionOf(url) {
  try {
    const pathname = new URL(url).pathname;
    const base = pathname.split('/').pop() || '';
    const idx = base.lastIndexOf('.');
    if (idx === -1) return '';
    return base.slice(idx + 1).toLowerCase().slice(0, 12);
  } catch (_) {
    return '';
  }
}

const BACKUP_ARCHIVE_RE = /\.(?:zip|tar|tar\.gz|tgz|rar|7z|gz|bz2)(?:$|[/?#])/i;
const BACKUP_NAME_RE = /(?:^|[\/_.-])(?:backup|backups|bak|dump|dumps|db|database|data|site|www|public|public_html|html|source|src|app|files?)(?:[\/_.-]|$)/i;

function isSensitiveArchive(value) {
  const text = String(value || '');
  if (!BACKUP_ARCHIVE_RE.test(text)) return false;
  try {
    return BACKUP_NAME_RE.test(new URL(text).pathname);
  } catch (_) {
    return BACKUP_NAME_RE.test(text);
  }
}

function isExcludedMedia(url) {
  const ext = extensionOf(url);
  if (!ext || !MEDIA_SET.has(ext)) return false;
  return !isSensitiveArchive(url);
}

function urlInScope(value, domain, scope = 'root', exclude = null) {
  const host = normalizeHost(value);
  const root = normalizeHost(domain);
  if (!host || !root) return false;
  if (exclude && exclude.test(host)) return false;
  if (scope === 'subs') {
    return host === root || host.endsWith(`.${root}`);
  }
  return host === root || host === `www.${root}`;
}

function hasParams(url) {
  try {
    const u = new URL(url);
    return u.search.length > 1;
  } catch (_) {
    return false;
  }
}

function classifyUrls(urls) {
  const extensions = {};
  let withParams = 0;
  for (const url of urls) {
    if (hasParams(url)) withParams += 1;
    const ext = extensionOf(url);
    const key = ext || '(none)';
    extensions[key] = (extensions[key] || 0) + 1;
  }
  return { withParams, extensions };
}

function formatDuration(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '-';
  if (ms < 1000) return `${ms}ms`;
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const rs = s % 60;
  if (m < 60) return `${m}m ${rs}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

function dedupe(items) {
  return Array.from(new Set((items || []).filter(Boolean)));
}

function statusSortValue(status) {
  const n = Number(status);
  if (!Number.isFinite(n) || n <= 0) return 1000;
  if (n === 200) return 0;
  if (n >= 200 && n < 300) return 1;
  if (n >= 300 && n < 400) return 2;
  if (n >= 400 && n < 500) return 3;
  if (n >= 500) return 4;
  return 5;
}

const STATUS_TEXT = {
  200: 'OK',
  201: 'Created',
  202: 'Accepted',
  204: 'No Content',
  301: 'Moved Permanently',
  302: 'Found',
  303: 'See Other',
  307: 'Temporary Redirect',
  308: 'Permanent Redirect',
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Method Not Allowed',
  429: 'Too Many Requests',
  500: 'Server Error',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
};

function statusLabel(status) {
  const n = Number(status);
  if (!Number.isFinite(n) || n <= 0) return '---';
  return `${n}`;
}

function statusText(status) {
  const n = Number(status);
  if (!Number.isFinite(n) || n <= 0) return '---';
  return STATUS_TEXT[n] ? `${n} ${STATUS_TEXT[n]}` : `${n}`;
}

function statusLine(status, url, redirectUrl) {
  const base = `[${statusLabel(status)}] ${url || ''}`.trimEnd();
  return redirectUrl ? `${base} -> ${redirectUrl}` : base;
}

module.exports = {
  normalizeHost,
  normalizeUrl,
  parseJsonLines,
  extensionOf,
  isExcludedMedia,
  isSensitiveArchive,
  urlInScope,
  hasParams,
  classifyUrls,
  formatDuration,
  dedupe,
  statusSortValue,
  statusLabel,
  statusText,
  statusLine,
};
