'use strict';

const http = require('http');
const https = require('https');
const zlib = require('zlib');

const USER_AGENT = 'ReconnFox333/1.0 (authorised reconnaissance)';

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, Number(ms) || 0)));
}

function requestOnce(url, opts) {
  return new Promise((resolve) => {
    let settled = false;
    let hardTimer = null;
    const done = (value) => {
      if (settled) return;
      settled = true;
      if (hardTimer) clearTimeout(hardTimer);
      resolve(value);
    };

    let parsed;
    try {
      parsed = new URL(url);
    } catch (err) {
      return done({ error: err });
    }
    if (!/^https?:$/i.test(parsed.protocol)) {
      return done({ error: new Error('Unsupported protocol') });
    }
    const lib = parsed.protocol === 'https:' ? https : http;
    const timeout = Math.max(1000, Number(opts.timeoutMs) || 10000);
    const maxBytes = Math.max(1024, Number(opts.maxBytes) || 512 * 1024);

    const req = lib.request(
      parsed,
      {
        method: opts.method || 'GET',
        headers: {
          'User-Agent': opts.userAgent || USER_AGENT,
          Accept: '*/*',
          'Accept-Encoding': 'gzip, deflate, br',
          Connection: 'close',
          ...(opts.headers || {}),
        },
        rejectUnauthorized: false,
        timeout,
      },
      (res) => {
        const headers = res.headers || {};
        let stream = res;
        const encoding = String(headers['content-encoding'] || '').toLowerCase();
        try {
          if (encoding.includes('br')) stream = res.pipe(zlib.createBrotliDecompress());
          else if (encoding.includes('gzip')) stream = res.pipe(zlib.createGunzip());
          else if (encoding.includes('deflate')) stream = res.pipe(zlib.createInflate());
        } catch (_) {
          stream = res;
        }

        const chunks = [];
        let size = 0;
        let truncated = false;
        let finished = false;

        const finish = (error) => {
          if (finished) return;
          finished = true;
          done({
            statusCode: res.statusCode || 0,
            headers,
            body: Buffer.concat(chunks).toString('utf8'),
            truncated,
            error,
          });
        };

        stream.on('data', (chunk) => {
          if (finished || size >= maxBytes) return;
          const remain = maxBytes - size;
          chunks.push(chunk.length > remain ? chunk.slice(0, remain) : chunk);
          size += Math.min(chunk.length, remain);
          if (size < maxBytes) return;
          truncated = true;
          try {
            res.destroy();
          } catch (_) {
            /* ignore */
          }
          try {
            stream.destroy();
          } catch (_) {
            /* ignore */
          }
          try {
            req.destroy();
          } catch (_) {
            /* ignore */
          }
          finish(null);
        });
        stream.on('end', () => finish(null));
        stream.on('error', (err) => finish(err));
      }
    );

    hardTimer = setTimeout(() => {
      try {
        req.destroy();
      } catch (_) {
        /* ignore */
      }
      done({ error: new Error('Request timed out') });
    }, timeout + 1000);
    req.on('timeout', () => {
      req.destroy(new Error('Request timed out'));
    });
    req.on('error', (err) => done({ error: err }));
    req.end();
  });
}

async function fetchUrl(url, opts = {}) {
  const maxRedirects = Number.isFinite(opts.maxRedirects) ? opts.maxRedirects : 3;
  let current = url;
  let redirectUrl = null;
  let last = null;

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const res = await requestOnce(current, opts);
    if (res.error && !res.statusCode) {
      return {
        url,
        final_url: current,
        status_code: 0,
        redirect_url: redirectUrl,
        content_type: '',
        content_length: 0,
        body: '',
        error: res.error.message,
      };
    }
    last = res;
    const location = res.headers && res.headers.location;
    if (location && res.statusCode >= 300 && res.statusCode < 400) {
      let next;
      try {
        next = new URL(location, current).toString();
      } catch (_) {
        next = null;
      }
      if (!next || hop === maxRedirects) break;
      if (!redirectUrl) redirectUrl = next;
      current = next;
      continue;
    }
    break;
  }

  const headers = (last && last.headers) || {};
  const contentLength = Number(headers['content-length']);
  return {
    url,
    final_url: current,
    status_code: (last && last.statusCode) || 0,
    redirect_url: redirectUrl,
    location: headers.location || null,
    content_type: headers['content-type'] || '',
    content_length: Number.isFinite(contentLength) ? contentLength : (last && last.body ? Buffer.byteLength(last.body) : 0),
    body: (last && last.body) || '',
    truncated: Boolean(last && last.truncated),
    error: last && last.error ? last.error.message : null,
  };
}

async function mapLimit(items, limit, worker) {
  const list = Array.from(items || []);
  const out = new Array(list.length);
  let cursor = 0;
  const workers = Math.max(1, Math.min(Number(limit) || 1, list.length || 1));
  async function run() {
    while (cursor < list.length) {
      const index = cursor;
      cursor += 1;
      out[index] = await worker(list[index], index);
    }
  }
  await Promise.all(Array.from({ length: workers }, run));
  return out;
}

module.exports = { sleep, fetchUrl, requestOnce, mapLimit, USER_AGENT };
