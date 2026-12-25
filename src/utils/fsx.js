'use strict';

const fs = require('fs');
const path = require('path');

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function exists(p) {
  try {
    return fs.existsSync(p);
  } catch (_) {
    return false;
  }
}

function readText(p) {
  try {
    return fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, '');
  } catch (_) {
    return '';
  }
}

function readLines(p) {
  const txt = readText(p);
  if (!txt) return [];
  return txt
    .split(/\r?\n/)
    .map((l) => l.replace(/\u0000/g, '').trim())
    .filter((l) => l.length > 0);
}

function writeText(p, text) {
  ensureDir(path.dirname(p));
  fs.writeFileSync(p, text, 'utf8');
  return p;
}

function writeLines(p, lines) {
  const arr = Array.isArray(lines) ? lines : Array.from(lines || []);
  return writeText(p, arr.length ? arr.join('\n') + '\n' : '');
}

function appendLines(p, lines) {
  ensureDir(path.dirname(p));
  const arr = Array.isArray(lines) ? lines : [lines];
  fs.appendFileSync(p, arr.join('\n') + '\n', 'utf8');
  return p;
}

function readJson(p, fallback = null) {
  try {
    return JSON.parse(readText(p));
  } catch (_) {
    return fallback;
  }
}

function writeJson(p, data) {
  ensureDir(path.dirname(p));
  fs.writeFileSync(p, JSON.stringify(data, null, 2) + '\n', 'utf8');
  return p;
}

function copyFile(src, dest) {
  try {
    ensureDir(path.dirname(dest));
    fs.copyFileSync(src, dest);
    return true;
  } catch (_) {
    return false;
  }
}

function readBase64(p) {
  try {
    return fs.readFileSync(p).toString('base64');
  } catch (_) {
    return null;
  }
}

function safeName(name) {
  return String(name)
    .replace(/^https?:\/\//i, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_|_$/g, '')
    .slice(0, 120) || 'target';
}

function timestamp(date = new Date()) {
  const p = (n) => String(n).padStart(2, '0');
  return (
    date.getFullYear() +
    p(date.getMonth() + 1) +
    p(date.getDate()) +
    '-' +
    p(date.getHours()) +
    p(date.getMinutes()) +
    p(date.getSeconds())
  );
}

function uniqueSorted(items) {
  return Array.from(new Set(items.filter(Boolean))).sort();
}

function fileSize(p) {
  try {
    return fs.statSync(p).size;
  } catch (_) {
    return 0;
  }
}

function remove(p) {
  try {
    fs.rmSync(p, { force: true });
    return true;
  } catch (_) {
    return false;
  }
}

module.exports = {
  ensureDir,
  exists,
  readText,
  readLines,
  writeText,
  writeLines,
  appendLines,
  readJson,
  writeJson,
  copyFile,
  readBase64,
  safeName,
  timestamp,
  uniqueSorted,
  fileSize,
  remove,
};
