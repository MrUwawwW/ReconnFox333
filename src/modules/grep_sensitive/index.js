'use strict';

const crypto = require('crypto');
const { fetchUrl, sleep, mapLimit } = require('../../utils/http');
const {
  normalizeUrl,
  isExcludedMedia,
  isSensitiveArchive,
  urlInScope,
  statusSortValue,
  statusText,
} = require('../../utils/url');
const {
  SENSITIVE_KEYWORDS,
  SENSITIVE_CONTENT_TYPES,
} = require('../../config/config');

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const KEYWORD_RULES = [];
for (const [category, keywords] of Object.entries(SENSITIVE_KEYWORDS)) {
  for (const keyword of keywords) {
    KEYWORD_RULES.push({
      category,
      keyword,
      regex: new RegExp(`\\b${escapeRegExp(keyword)}\\b`, 'i'),
    });
  }
}

const SENSITIVE_PROBE_PATHS = [
  '/.env',
  '/.env.local',
  '/.env.production',
  '/.git/config',
  '/.git/HEAD',
  '/.git/logs/HEAD',
  '/.svn/entries',
  '/.DS_Store',
  '/backup.zip',
  '/backup.tar.gz',
  '/site-backup.zip',
  '/www.zip',
  '/db.sql',
  '/dump.sql',
  '/database.sql',
  '/backup.sql',
  '/error.log',
  '/debug.log',
  '/access.log',
  '/app.log',
  '/laravel.log',
  '/storage/logs/laravel.log',
  '/wp-content/debug.log',
  '/npm-debug.log',
  '/yarn-error.log',
  '/php_errors.log',
  '/config.php.bak',
  '/wp-config.php.bak',
  '/web.config',
  '/configuration.php.bak',
  '/composer.lock',
  '/package-lock.json',
  '/docker-compose.yml',
  '/Dockerfile',
  '/server-status',
  '/phpinfo.php',
  '/actuator/env',
  '/actuator/heapdump',
  '/swagger.json',
  '/openapi.json',
  '/graphql',
  '/credentials.json',
  '/secrets.yml',
  '/database.yml',
  '/.aws/credentials',
  '/id_rsa',
];

const BACKUP_ARCHIVE_RE = /\.(?:zip|tar|tar\.gz|tgz|rar|7z|gz|bz2)(?:$|[/?#])/i;

const PATH_RULES = [
  { category: 'Files', confidence: 98, regex: /(?:^|\/)\.(?:env|git|svn|hg)(?:[./]|$)/i },
  {
    category: 'Files',
    confidence: 97,
    regex: /(?:^|\/)(?:\.git\/(?:config|head|index|logs\/head)|\.svn\/(?:entries|wc\.db)|\.hg\/)/i,
  },
  {
    category: 'Files',
    confidence: 96,
    regex: /(?:^|\/)(?:\.htaccess|\.htpasswd|\.npmrc|\.dockercfg|\.aws\/credentials|id_(?:rsa|dsa|ecdsa|ed25519))(?:$|[/?#])/i,
  },
  {
    category: 'Config',
    confidence: 94,
    regex: /(?:^|\/)(?:wp-config|configuration|settings|config|database|db|credentials|secrets?)\.(?:php|inc|json|ya?ml|ini|conf|txt|xml|bak|old|save|backup|dist|sample|example)(?:$|[/?#])/i,
  },
  {
    category: 'Files',
    confidence: 94,
    regex: /\.(?:bak|old|orig|save|swp|swo|pem|key|p12|pfx|ds_store)(?:$|[/?#])/i,
  },
  {
    category: 'Backup',
    confidence: 93,
    regex: /\.(?:sql|dump|sqlite|db)(?:\.(?:gz|bz2|zip|tar|tgz))?(?:$|[/?#])/i,
  },
  {
    category: 'Backup',
    confidence: 86,
    regex: BACKUP_ARCHIVE_RE,
    sensitiveArchive: true,
  },
  {
    category: 'Files',
    confidence: 90,
    regex: /(?:^|\/)(?:backup|backups|db|database|dump|dumps|logs?|private|credentials|secrets?)(?:\/|$)/i,
  },
  {
    category: 'Config',
    confidence: 90,
    regex: /(?:^|\/)(?:config|credentials|secrets?)\.(?:json|ya?ml|ini|conf|php|js|txt|xml)$/i,
  },
  {
    category: 'Config',
    confidence: 88,
    regex: /(?:^|\/)(?:composer\.lock|package-lock\.json|yarn\.lock|docker-compose\.ya?ml|dockerfile|\.npmrc|\.dockercfg)(?:$|[/?#])/i,
  },
  {
    category: 'Config',
    confidence: 91,
    regex: /(?:^|\/)(?:actuator\/(?:env|heapdump|health|metrics)|swagger\.json|openapi\.json|swagger-ui)(?:$|[/?#])/i,
  },
  {
    category: 'Config',
    confidence: 89,
    regex: /(?:^|\/)(?:credentials\.json|secrets\.ya?ml|database\.ya?ml|settings\.py|local_settings\.py)(?:$|[/?#])/i,
  },
  { category: 'Files', confidence: 82, regex: /(?:^|\/)(?:swagger|api-docs|graphql)(?:\/|$)/i },
  {
    category: 'Logs',
    confidence: 92,
    regex: /(?:^|\/)(?:debug|phpinfo|server-status|actuator|error_log|access_log)(?:\/|$)/i,
  },
  {
    category: 'Logs',
    confidence: 91,
    regex: /(?:^|\/)(?:storage\/logs\/|wp-content\/)?(?:laravel|npm-debug|yarn-error|php_errors?|mysql|auth|syslog|access|error|debug|server|app|application)\.log(?:\.\d+|\.gz)?(?:$|[/?#])/i,
  },
  { category: 'Logs', confidence: 88, regex: /\.log(?:$|[/?#])/i },
];

const SECRET_RULES = [
  { confidence: 99, regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
  { confidence: 98, regex: /AKIA[0-9A-Z]{16}/ },
  { confidence: 97, regex: /AIza[0-9A-Za-z_-]{35}/ },
  { confidence: 97, regex: /sk_live_[0-9A-Za-z]{20,}/ },
  { confidence: 96, regex: /xox[baprs]-[0-9A-Za-z-]{10,}/ },
  { confidence: 96, regex: /gh[pousr]_[A-Za-z0-9]{30,}/ },
  {
    confidence: 92,
    regex: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
  },
  { confidence: 92, regex: /(?:mongodb|postgres|postgresql|mysql|redis):\/\/[^\s"'<>]{6,}/i },
  {
    confidence: 78,
    placeholderSensitive: true,
    regex: /(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)[\s"']*[:=][\s"']*[^\s"'<>]{6,}/i,
  },
  { confidence: 88, regex: /authorization\s*:\s*bearer\s+[A-Za-z0-9._-]{12,}/i },
];

const LOG_RULES = [
  { confidence: 86, regex: /stack trace/i },
  { confidence: 86, regex: /traceback \(most recent call last\)/i },
  { confidence: 88, regex: /SQLSTATE\[[A-Z0-9]+\]/i },
  { confidence: 86, regex: /SQL syntax.*MySQL/i },
  { confidence: 84, regex: /ORA-\d{4,}/i },
  { confidence: 78, regex: /undefined index/i },
  { confidence: 78, regex: /fatal error/i },
  { confidence: 90, regex: /phpinfo\(\)/i },
  {
    confidence: 80,
    regex: /(?:^|\n)\s*(?:\d{1,3}\.){3}\d{1,3}\s+-\s+-\s+\[[^\]]+\]\s+"(?:GET|POST|PUT|HEAD|DELETE)\s+/m,
  },
  {
    confidence: 66,
    regex: /(?:^|\n)\s*\[(?:error|warn|warning|fatal)\]\s+[^\n]{8,}/i,
  },
  {
    confidence: 84,
    regex: /(?:^|\n)\s*(?:Exception in thread|Caused by:)\s+[\w.$]+(?:Exception|Error)\b/i,
  },
  {
    confidence: 82,
    regex: /(?:^|\n)\s*at\s+[\w.$]+\([^)]*\.java:\d+\)/m,
  },
  {
    confidence: 80,
    regex: /(?:PHP )?(?:Fatal error|Parse error|Warning|Notice):\s+.+\s+on line \d+/i,
  },
  {
    confidence: 84,
    regex: /(?:PDOException|SequelizeDatabaseError|MongoError|ECONNREFUSED|ENOENT|ETIMEDOUT|panic:|goroutine \d+ \[)/,
  },
  {
    confidence: 78,
    regex: /(?:^|\n)\s*#\d+\s+\/.*\.php\(\d+\)/m,
  },
];

const BACKUP_RULES = [
  { confidence: 94, regex: /-- (?:MySQL|MariaDB|PostgreSQL) dump/i },
  { confidence: 92, regex: /\bCREATE TABLE\s+[`"']?[A-Za-z0-9_]+[`"']?\s*\(/i },
  { confidence: 88, regex: /\bINSERT INTO\s+[`"']?[A-Za-z0-9_]+[`"']?\s+(?:VALUES|\(|SELECT)/i },
  { confidence: 90, regex: /SQLite format 3\0/ },
];

const CONFIG_RULES = [
  {
    confidence: 80,
    regex: /(?:^|\n)\s*(?:DB_|DATABASE_|AWS_|SMTP_|MAIL_|REDIS_|MONGO_|STRIPE_|SENDGRID_|JWT_|APP_KEY|SECRET_KEY)[A-Z0-9_]*\s*[=:]\s*[^\s#]{4,}/m,
  },
  {
    confidence: 70,
    regex: /(?:^|\n)\s*(?:database|db|redis|mongo|mysql|postgres)_(?:host|name|user|password|port|uri|url)\s*[=:]\s*[^\s#]{4,}/im,
  },
];

const BROKEN_LINK_ATTR_RE = /\b(href|src|action)\s*=\s*["'](https?:\/\/[^"']+)["']/gi;
const SAFE_EXTERNAL_HOST_RE = /(^|\.)(?:w3\.org|schema\.org|google-analytics\.com|googletagmanager\.com|gstatic\.com|googleapis\.com|cloudflare\.com|cdnjs\.cloudflare\.com|jsdelivr\.net|unpkg\.com|bootstrapcdn\.com|jquery\.com|fontawesome\.com)$/i;
const HIJACK_HOST_RE = /(^|\.)(?:twitter\.com|facebook\.com|instagram\.com|linkedin\.com|youtube\.com|github\.com|github\.io|s3\.amazonaws\.com|herokuapp\.com|netlify\.app|vercel\.app|surge\.sh|azurewebsites\.net|cloudfront\.net|myshopify\.com|wordpress\.com|blogspot\.com|tumblr\.com|ngrok\.io|glitch\.me|repl\.co)$/i;

function brokenLinkFindings(body, ctx, pageUrl) {
  const found = [];
  if (!body) return found;
  const d = ctx.config.defaults;
  const scope = ctx.options.urlScope || d.urlScope;
  const seen = new Set();
  BROKEN_LINK_ATTR_RE.lastIndex = 0;
  let match;
  while ((match = BROKEN_LINK_ATTR_RE.exec(body))) {
    if (found.length >= 8) break;
    let link;
    try {
      link = new URL(match[2]);
    } catch (_) {
      continue;
    }
    if (!/^https?:$/i.test(link.protocol)) continue;
    if (urlInScope(link.href, ctx.domain, scope, ctx.exclude)) continue;
    const host = link.hostname.toLowerCase();
    if (SAFE_EXTERNAL_HOST_RE.test(host)) continue;
    if (seen.has(host)) continue;
    seen.add(host);
    let confidence = 54;
    if (HIJACK_HOST_RE.test(host)) confidence += 10;
    if (host.includes(String(ctx.domain || '').toLowerCase())) confidence += 24;
    if (match[1].toLowerCase() !== 'href') confidence += 5;
    found.push({
      category: 'Broken Link Hijacking',
      match: `${match[1]} ${host} -> ${link.href}`.slice(0, 180),
      confidence,
      evidence: 'body',
      target: link.href,
      page: pageUrl,
    });
  }
  return found;
}

const XSS_VALUE_RE = /(?:<script|onerror\s*=|onload\s*=|javascript:|prompt\(|alert\()/i;
const LFI_VALUE_RE = /(?:\.\.\/|\.\.\\|%2e%2e(?:%2f|%5c)|(?:^|[/\\])(?:etc\/(?:passwd|shadow|hosts)|proc\/self\/environ|windows\/win\.ini)|\b(?:php|phar|zip|glob|expect):\/\/)/i;
const SSRF_VALUE_RE = /(?:^|[\s"'=])(?:https?:\/\/(?:127(?:\.\d{1,3}){3}|localhost|0\.0\.0\.0|169\.254\.169\.254|\[::1\]|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})|(?:file|gopher|dict|ftp):\/\/)/i;
const SSTI_VALUE_RE = /(?:\{\{[\s\S]{1,40}\}\}|\$\{[\s\S]{1,40}\}|<%=[\s\S]{1,40}%>|\b(?:freemarker|velocity|twig|jinja2?|smarty|handlebars)\b)/i;

const PARAM_VALUE_RULES = [
  {
    category: 'XSS',
    confidence: 88,
    regex: /(?:<script|onerror\s*=|onload\s*=|javascript:|prompt\(|alert\(|document\.cookie)/i,
  },
  {
    category: 'SQLi',
    confidence: 84,
    regex: /(?:'\s*(?:or|and)\s+'?1'?\s*=\s*'?1|--\s|#\s|\/\*!|\bunion\b[\s\S]{0,24}\bselect\b|\bsleep\s*\(|\bbenchmark\s*\(|waitfor\s+delay|information_schema)/i,
  },
  {
    category: 'LFI',
    confidence: 82,
    regex: LFI_VALUE_RE,
  },
  {
    category: 'SSRF',
    confidence: 80,
    regex: SSRF_VALUE_RE,
  },
  {
    category: 'SSTI',
    confidence: 78,
    regex: SSTI_VALUE_RE,
  },
  {
    category: 'Open Redirect',
    confidence: 84,
    regex: /^(?:https?:)?\/\/|^(?:%2f%2f|\/\/)|^\\\\/i,
  },
  {
    category: 'Command Injection',
    confidence: 86,
    regex: /(?:;|\||&&|\$\(|`|%0a|%0d|\bwhoami\b|\bping\s+-c|\/etc\/passwd|\bcmd(?:\.exe)?\b|\bexec\b)/i,
  },
];

const VULN_CATEGORIES = [
  'Open Redirect',
  'XSS',
  'SQLi',
  'LFI',
  'SSRF',
  'SSTI',
  'Command Injection',
  'CSRF',
  'Broken Link Hijacking',
  'IDOR',
];

const QUERY_BASE_CONFIDENCE = {
  Auth: 82,
  XSS: 90,
  IDOR: 58,
  SQLi: 58,
  'Open Redirect': 62,
  'Command Injection': 74,
  CSRF: 78,
  Files: 60,
  Logs: 66,
};

const GENERIC_PARAM_KEYS = new Set([
  'id', 'user', 'account', 'profile', 'admin', 'role', 'tenant', 'customer',
  'url', 'next', 'to', 'goto', 'target', 'file', 'path', 'dir', 'directory',
  'page', 'view', 'log', 'debug', 'error', 'query', 'db', 'database', 'limit',
  'offset', 'select', 'union', 'where', 'redirect', 'return', 'callback',
  'run', 'process', 'command', 'cmd',
]);

function clampConfidence(value) {
  return Math.max(0, Math.min(100, Math.round(value)));
}

function queryConfidence(category, key, value) {
  const k = String(key || '').toLowerCase();
  let score = QUERY_BASE_CONFIDENCE[category] || 55;
  if (GENERIC_PARAM_KEYS.has(k)) score -= 18;
  if (/(^|_)(id|uid|url|path|file|dir|page|view|to)(_|$)/i.test(k)) score -= 8;
  if (/(token|secret|password|passwd|api[_-]?key|authorization|session|jwt|csrf|xsrf)/i.test(k)) {
    score = Math.max(score, 84);
  }
  if (/(csrf|xsrf|authenticity_token|requestverificationtoken)/i.test(k)) {
    score = Math.max(score, 88);
  }
  if (/(cmd|exec|execute|command|shell|system|ping|eval|payload)/i.test(k)) {
    score = Math.max(score, 78);
  }
  if (/(redirect|return|next|callback|dest|target)/i.test(k)) score = Math.max(score, 66);
  if (/(file|path|download|upload|include|template)/i.test(k)) score = Math.max(score, 64);
  if (String(value || '').trim().length >= 3) score += 3;
  return clampConfidence(score);
}

function manualCommand(url) {
  const escaped = String(url || '').replace(/"/g, '\\"');
  return `curl -i -s -k -L --max-time 15 "${escaped}"`;
}

function contentTypeAllowed(contentType) {
  const type = String(contentType || '').toLowerCase().split(';')[0].trim();
  if (!type) return true;
  return SENSITIVE_CONTENT_TYPES.some((allowed) => type.startsWith(allowed));
}

function soft404Match(target, baseline) {
  if (!target || !baseline) return false;
  if (!target.status_code || !baseline.status_code) return false;
  if (Number(target.status_code) !== Number(baseline.status_code)) return false;
  const a = Number(target.content_length) || 0;
  const b = Number(baseline.content_length) || 0;
  if (!a && !b) return false;
  const tolerance = Math.max(32, Math.round(b * 0.02));
  return Math.abs(a - b) <= tolerance;
}

function snippet(text, index, length) {
  const start = Math.max(0, index - 40);
  const end = Math.min(text.length, index + length + 40);
  return String(text.slice(start, end)).replace(/\s+/g, ' ').trim().slice(0, 180);
}

function falseNegativeScore(hit, source) {
  let score = 50;
  if (hit.evidence === 'query') score = 72;
  else if (hit.evidence === 'path') score = 48;
  else if (hit.evidence === 'body') score = 28;
  if (source === 'probe') score += 4;
  else if (source === 'dirsearch') score -= 6;
  else if (source === 'dork') score += 2;
  if (hit.category === 'Broken Link Hijacking') score += 18;
  return clampConfidence(score);
}

function scoreFinding(hit, statusCode, source) {
  let trueScore = clampConfidence(hit.confidence == null ? 0 : hit.confidence);
  if (hit.evidence === 'body') trueScore += 6;
  if (hit.evidence === 'query') trueScore -= 2;
  if (source === 'dirsearch') trueScore += 4;
  else if (source === 'dork') trueScore += 3;
  else if (source === 'probe') trueScore += 1;
  if (statusCode === 200) trueScore += 4;
  else if (statusCode === 401 || statusCode === 403) trueScore -= 8;
  else if (statusCode >= 300 && statusCode < 400) trueScore -= 4;
  else if (statusCode >= 500) trueScore -= 10;
  else if (statusCode == null) trueScore -= 4;
  trueScore = clampConfidence(trueScore);
  const falseScore = 100 - trueScore;
  const fnScore = falseNegativeScore(hit, source);
  let verdict = 'likely-false';
  if (trueScore >= 85) verdict = 'likely-true';
  else if (trueScore >= 65) verdict = 'needs-review';
  else if (trueScore >= 45) verdict = 'weak';
  return {
    trueScore,
    falseScore,
    falsePositiveScore: falseScore,
    falseNegativeScore: fnScore,
    verdict,
  };
}

function isPlaceholderSecret(matchText) {
  const value = String(matchText)
    .split(/[:=]/)
    .slice(1)
    .join('=')
    .trim()
    .replace(/^["']|["']$/g, '');
  if (!value) return true;
  if (/(?:process\.env|os\.environ|getenv|import\.meta\.env|env\[|config\.|settings\.)/i.test(value)) {
    return true;
  }
  return /^(?:\*{4,}|x{4,}|\.{3,}|null|none|undefined|false|true|changeme|change_me|password|passwd|secret|token|example|sample|dummy|test|your[_-]?(?:password|secret|token|key)|<[^>]+>|\$\{[^}]+\})$/i.test(
    value
  );
}

function urlFindings(url) {
  const found = new Map();
  const add = (category, match, confidence, evidence) => {
    const key = `${category}|${match}`;
    const existing = found.get(key);
    if (!existing || confidence > existing.confidence) {
      found.set(key, { category, match, confidence, evidence });
    }
  };
  let parsed;
  try {
    parsed = new URL(url);
  } catch (_) {
    return [];
  }

  for (const [key, value] of parsed.searchParams.entries()) {
    const match = `${key}=${String(value).slice(0, 80)}`;
    for (const rule of KEYWORD_RULES) {
      if (!rule.regex.test(key)) continue;
      if (rule.category === 'XSS' && !XSS_VALUE_RE.test(value)) break;
      add(rule.category, match, queryConfidence(rule.category, key, value), 'query');
      break;
    }
    for (const rule of PARAM_VALUE_RULES) {
      if (!rule.regex.test(value)) continue;
      add(rule.category, match, rule.confidence, 'query');
    }
  }

  const pathname = parsed.pathname;
  for (const rule of PATH_RULES) {
    if (!rule.regex.test(pathname)) continue;
    if (rule.sensitiveArchive && !isSensitiveArchive(pathname)) continue;
    add(rule.category, pathname.slice(0, 180), rule.confidence, 'path');
    break;
  }

  return Array.from(found.values());
}

function bodyFindings(body, ctx, pageUrl) {
  const found = [];
  if (!body) return found;
  for (const rule of SECRET_RULES) {
    const match = rule.regex.exec(body);
    if (!match) continue;
    if (rule.placeholderSensitive && isPlaceholderSecret(match[0])) continue;
    found.push({
      category: 'Secrets',
      match: snippet(body, match.index, match[0].length),
      confidence: rule.confidence,
      evidence: 'body',
    });
  }
  for (const rule of LOG_RULES) {
    const match = rule.regex.exec(body);
    if (!match) continue;
    found.push({
      category: 'Logs',
      match: snippet(body, match.index, match[0].length),
      confidence: rule.confidence,
      evidence: 'body',
    });
  }
  for (const rule of BACKUP_RULES) {
    const match = rule.regex.exec(body);
    if (!match) continue;
    found.push({
      category: 'Backup',
      match: snippet(body, match.index, match[0].length),
      confidence: rule.confidence,
      evidence: 'body',
    });
  }
  for (const rule of CONFIG_RULES) {
    const match = rule.regex.exec(body);
    if (!match) continue;
    found.push({
      category: 'Config',
      match: snippet(body, match.index, match[0].length),
      confidence: rule.confidence,
      evidence: 'body',
    });
  }
  found.push(...brokenLinkFindings(body, ctx, pageUrl));
  return found;
}

function buildVulnCandidates(findings) {
  const categories = {};
  for (const category of VULN_CATEGORIES) categories[category] = [];
  for (const finding of findings) {
    if (!categories[finding.category]) continue;
    categories[finding.category].push({
      url: finding.url,
      status_code: finding.status_code,
      match: finding.match,
      verdict: finding.verdict,
      true_score: finding.true_score,
      false_positive_score: finding.false_positive_score,
      false_negative_score: finding.false_negative_score,
      evidence: finding.evidence,
      source: finding.source,
      manual_test: finding.manual_test,
    });
  }
  const total = VULN_CATEGORIES.reduce((sum, category) => sum + categories[category].length, 0);
  const present = {};
  for (const category of VULN_CATEGORIES) {
    if (categories[category].length) present[category] = categories[category];
  }
  return { total, categories: present };
}

function vulnCandidatesText(candidates) {
  const lines = ['# Vulnerability Candidates', `Total: ${candidates.total}`, ''];
  for (const category of VULN_CATEGORIES) {
    const list = candidates.categories[category] || [];
    if (!list.length) continue;
    lines.push(`## ${category} (${list.length})`);
    for (const item of list) {
      lines.push(
        `[${item.status_code == null ? '---' : item.status_code}] [true ${item.true_score}% / FP ${item.false_positive_score}% / FN ${item.false_negative_score}%] [${item.verdict}] ${item.url} -> ${item.match}`
      );
    }
    lines.push('');
  }
  if (!candidates.total) lines.push('No vulnerability candidates found.');
  return `${lines.join('\n').trimEnd()}\n`;
}

function statusFromRecord(record) {
  if (!record) return null;
  const value = record.status_code != null ? record.status_code : record.status;
  return value != null && Number.isFinite(Number(value)) ? Number(value) : null;
}

function loadUrlMap(ctx) {
  const map = new Map();
  const d = ctx.config.defaults;
  const scope = ctx.options.urlScope || d.urlScope;
  const allowMedia = (normalized) => !isExcludedMedia(normalized) || isSensitiveArchive(normalized);
  const add = (url, record, source) => {
    const normalized = normalizeUrl(url);
    if (!normalized || !allowMedia(normalized)) return;
    if (!urlInScope(normalized, ctx.domain, scope, ctx.exclude)) return;
    if (!map.has(normalized)) {
      map.set(normalized, {
        url: normalized,
        status_code: statusFromRecord(record),
        redirect_url: (record && record.redirect_url) || null,
        source: source || 'unknown',
      });
    }
  };

  for (const record of ctx.ws.readJson('live.json', []) || []) {
    add(record.url || record.final_url, record, 'live');
  }
  for (const url of ctx.ws.readLines('live.txt')) add(url, null, 'live');
  for (const record of ctx.ws.readJson('crawled.json', []) || []) add(record.url, record, 'crawl');
  for (const record of ctx.ws.readJson('dork.json', []) || []) add(record.url, record, 'dork');
  for (const url of ctx.ws.readLines('dork-urls.txt')) add(url, null, 'dork');
  for (const group of ctx.ws.readJson('dirs.json', []) || []) {
    for (const finding of (group && group.findings) || []) add(finding.url, finding, 'dirsearch');
  }
  for (const finding of ctx.ws.readJson('dirs-flat.json', []) || []) {
    add(finding.url, finding, 'dirsearch');
  }
  for (const url of ctx.ws.readLines('all-urls.txt')) add(url, null, 'all-urls');
  if (map.size === 0) {
    for (const url of ctx.ws.readLines('crawled.txt')) add(url, null, 'crawl');
  }

  if (d.grepSensitiveProbe !== false) {
    const hostLimit = Math.max(1, Number(d.grepSensitiveProbeHosts) || 3);
    const origins = [];
    const seenOrigins = new Set();
    for (const url of map.keys()) {
      let origin;
      try {
        origin = new URL(url).origin;
      } catch (_) {
        continue;
      }
      if (seenOrigins.has(origin)) continue;
      seenOrigins.add(origin);
      origins.push(origin);
      if (origins.length >= hostLimit) break;
    }
    for (const origin of origins) {
      for (const candidate of SENSITIVE_PROBE_PATHS) {
        add(origin + candidate, { status_code: null }, 'probe');
      }
    }
  }

  return map;
}

async function run(ctx) {
  const { ws, logger } = ctx;
  ctx.data = ctx.data || {};
  const d = ctx.config.defaults;
  const delay = Math.max(0, Number(ctx.options.delay != null ? ctx.options.delay : d.delay));
  const baseTimeout = Number(ctx.options.httpTimeout || d.httpTimeout) || 10;
  const timeoutMs = Math.max(1, Math.min(baseTimeout, Number(d.grepTimeout) || 5)) * 1000;
  const concurrency = Math.max(1, Math.min(Number(d.grepConcurrency) || 5, 20));
  const configuredMin = Number(d.grepMinConfidence);
  const minConfidence = Number.isFinite(configuredMin) ? clampConfidence(configuredMin) : 45;
  const maxUrls = Number(d.grepMaxUrls || 0);

  const urlMap = loadUrlMap(ctx);
  let urls = Array.from(urlMap.keys()).sort();
  if (maxUrls > 0 && urls.length > maxUrls) {
    logger.warn(`Sensitive grep limited to first ${maxUrls} of ${urls.length} URLs (defaults.grepMaxUrls)`);
    urls = urls.slice(0, maxUrls);
  }

  if (urls.length === 0) {
    logger.warn('No URLs available for sensitive grep');
    ws.writeJson('sensitive_findings.json', []);
    ws.writeLines('sensitive_findings.txt', []);
    ctx.data.sensitive = [];
    return { skipped: true, detail: 'no URLs', counts: { sensitive: 0 } };
  }

  const findings = [];
  const seen = new Set();
  const softCache = new Map();

  const baselineFor = async (url) => {
    let origin;
    try {
      origin = new URL(url).origin;
    } catch (_) {
      return null;
    }
    if (!softCache.has(origin)) {
      const randomPath = `/${crypto.randomBytes(8).toString('hex')}`;
      softCache.set(
        origin,
        (async () => {
          await sleep(delay);
          return fetchUrl(origin + randomPath, { timeoutMs, maxRedirects: 1 });
        })()
      );
    }
    return softCache.get(origin);
  };

  let completed = 0;
  const addHits = (hits, url, statusCode, source) => {
    for (const hit of hits) {
      const scored = scoreFinding(hit, statusCode, source);
      if (scored.trueScore < minConfidence) continue;
      const key = `${url}|${statusCode || ''}|${hit.category}|${hit.match}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        url,
        status_code: statusCode,
        category: hit.category,
        match: hit.match,
        confidence: scored.trueScore,
        base_confidence: clampConfidence(hit.confidence == null ? 0 : hit.confidence),
        true_score: scored.trueScore,
        false_score: scored.falseScore,
        false_positive_score: scored.falsePositiveScore,
        false_negative_score: scored.falseNegativeScore,
        verdict: scored.verdict,
        evidence: hit.evidence || 'path',
        source: source || 'unknown',
        manual_test: manualCommand(url),
      });
    }
  };

  const reportProgress = (force) => {
    if (!force && completed % 25 !== 0) return;
    logger.info(
      `Sensitive grep: ${completed}/${urls.length} URL(s) scanned, ${findings.length} finding(s)`
    );
  };

  const scanUrl = async (url) => {
    const known = urlMap.get(url);
    const knownStatus = statusFromRecord(known);
    const knownError = knownStatus && knownStatus >= 400;
    const urlHits = urlFindings(url);
    let bodyHits = [];
    let statusCode = knownStatus;

    if (!knownError) {
      await sleep(delay);
      if (ctx.logger && typeof ctx.logger.live === 'function') {
        ctx.logger.live(`[+] Running: grep_sensitive | ${url}`);
      }

      const response = await fetchUrl(url, { timeoutMs, maxRedirects: 3 });
      statusCode = response.status_code || knownStatus || null;

      if (ctx.logger && typeof ctx.logger.live === 'function') {
        ctx.logger.live(`[+] Running: grep_sensitive | [${statusText(statusCode)}] ${url}`);
      }

      const isError = statusCode && statusCode >= 400;
      if (!isError && contentTypeAllowed(response.content_type)) {
        if (response.status_code && response.status_code < 400) {
          const baseline = await baselineFor(url);
          if (soft404Match(response, baseline)) {
            completed += 1;
            reportProgress(completed === urls.length);
            return;
          }
        }
        bodyHits = bodyFindings(response.body, ctx, url);
      }
    }

    const missing = statusCode === 404 || statusCode === 410;
    const unreachable = statusCode == null || Number(statusCode) === 0;
    if (!missing && !unreachable) addHits([...urlHits, ...bodyHits], url, statusCode, known && known.source);
    completed += 1;
    reportProgress(completed === urls.length);
  };

  logger.info(
    `Sensitive grep: scanning ${urls.length} URL(s) with concurrency ${concurrency}, ${timeoutMs / 1000}s timeout, min confidence ${minConfidence}%`
  );

  await mapLimit(urls, concurrency, async (url) => {
    try {
      await scanUrl(url);
    } catch (err) {
      completed += 1;
      if (logger && typeof logger.debug === 'function') {
        logger.debug(`Sensitive grep failed for ${url}: ${err.message}`);
      }
      reportProgress(completed === urls.length);
    }
  });

  findings.sort((a, b) => {
    if (b.true_score !== a.true_score) return b.true_score - a.true_score;
    const sa = statusSortValue(a.status_code);
    const sb = statusSortValue(b.status_code);
    if (sa !== sb) return sa - sb;
    if (a.category !== b.category) return a.category.localeCompare(b.category);
    return a.url.localeCompare(b.url);
  });

  ws.writeJson('sensitive_findings.json', findings);
  ws.writeLines(
    'sensitive_findings.txt',
    findings.map(
      (f) =>
        `[${f.status_code == null ? '---' : f.status_code}] [true ${f.true_score}% / FP ${f.false_positive_score}% / FN ${f.false_negative_score}%] [${f.verdict}] [${f.category}] ${f.url} -> ${f.match}`
    )
  );

  const vulnCandidates = buildVulnCandidates(findings);
  ws.writeJson('vuln_candidates.json', vulnCandidates);
  ws.writeLines(
    'vuln_candidates.txt',
    vulnCandidatesText(vulnCandidates).replace(/\n$/, '').split('\n')
  );

  const candidateSummary = VULN_CATEGORIES.map(
    (category) => `${category} ${(vulnCandidates.categories[category] || []).length}`
  )
    .filter((line) => !line.endsWith(' 0'))
    .join(', ');
  if (vulnCandidates.total) {
    logger.ok(`Vulnerability candidates: ${vulnCandidates.total} (${candidateSummary})`);
  }

  const avgConfidence = findings.length
    ? Math.round(findings.reduce((sum, finding) => sum + finding.true_score, 0) / findings.length)
    : 0;
  const avgFalse = findings.length
    ? Math.round(findings.reduce((sum, finding) => sum + finding.false_score, 0) / findings.length)
    : 0;
  const avgFalseNegative = findings.length
    ? Math.round(findings.reduce((sum, finding) => sum + finding.false_negative_score, 0) / findings.length)
    : 0;
  const likelyTrue = findings.filter((finding) => finding.verdict === 'likely-true').length;
  const needsReview = findings.filter((finding) => finding.verdict === 'needs-review').length;
  const detail = `${findings.length} sensitive finding(s), ${vulnCandidates.total} vuln candidate(s), avg true ${avgConfidence}% / FP ${avgFalse}% / FN ${avgFalseNegative}%, ${likelyTrue} likely true, ${needsReview} review, across ${urls.length} URL(s)`;
  logger.ok(`Sensitive grep: ${detail}`);

  ctx.data.sensitive = findings;
  ctx.data.vulnCandidates = vulnCandidates;

  return {
    detail,
    counts: {
      sensitive: findings.length,
      vulnCandidates: vulnCandidates.total,
      scanned: urls.length,
      confidence: avgConfidence,
      falseConfidence: avgFalse,
      falseNegative: avgFalseNegative,
      likelyTrue,
      needsReview,
    },
  };
}

module.exports = { name: 'grep_sensitive', run };

