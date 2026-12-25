'use strict';

const colors = require('./colors');

function pad2(n) {
  return String(n).padStart(2, '0');
}

function stamp() {
  const d = new Date();
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

class Logger {
  constructor(options = {}) {
    this.quiet = Boolean(options.quiet);
    this.json = Boolean(options.json);
    this.debugEnabled = Boolean(options.debug);
    this.stage = null;
    this.liveActive = false;
  }

  clearLive() {
    if (!this.liveActive) return;
    try {
      process.stdout.write('\r\x1b[K');
    } catch (_) {
      /* ignore */
    }
    this.liveActive = false;
  }

  live(text) {
    if (this.quiet || this.json || !process.stdout.isTTY) return;
    try {
      process.stdout.write('\r\x1b[K' + String(text).slice(0, 220));
      this.liveActive = true;
    } catch (_) {
      this.liveActive = false;
    }
  }

  module(name) {
    if (this.quiet || this.json) return;
    this.clearLive();
    process.stdout.write(colors.cyan('[+] Running module: ') + colors.orangeBold(name) + '\n');
  }

  setStage(name) {
    this.stage = name;
  }

  _prefix(level) {
    const time = colors.gray(stamp());
    let stage = '';
    if (this.stage) {
      stage = ' ' + colors.dimOrange(`[${this.stage}]`);
    }
    let tag = '';
    switch (level) {
      case 'info':
        tag = colors.cyan('INFO ');
        break;
      case 'ok':
        tag = colors.green(' OK  ');
        break;
      case 'warn':
        tag = colors.yellow('WARN ');
        break;
      case 'error':
        tag = colors.red('FAIL ');
        break;
      case 'debug':
        tag = colors.gray('DBG  ');
        break;
      case 'step':
        tag = colors.orange('>>>  ');
        break;
      default:
        tag = '     ';
    }
    return `${time} ${tag}${stage} `;
  }

  _write(level, msg) {
    if (this.quiet && level !== 'error') {
      return;
    }
    if (level === 'debug' && !this.debugEnabled) {
      return;
    }
    this.clearLive();
    const out = (this.json ? process.stderr : process.stdout);
    out.write(this._prefix(level) + msg + '\n');
  }

  info(msg) {
    this._write('info', msg);
  }

  ok(msg) {
    this._write('ok', msg);
  }

  warn(msg) {
    this._write('warn', msg);
  }

  error(msg) {
    this._write('error', msg);
  }

  debug(msg) {
    this._write('debug', msg);
  }

  step(msg) {
    this._write('step', msg);
  }

  banner(text) {
    if (this.quiet || this.json) {
      return;
    }
    process.stdout.write('\n' + text + '\n\n');
  }

  raw(text) {
    if (this.quiet || this.json) {
      return;
    }
    process.stdout.write(text + '\n');
  }

  summary(fields) {
    if (this.quiet || this.json) {
      return;
    }
    const lines = Object.entries(fields).map(
      ([k, v]) => `  ${colors.dim(k.padEnd(16))} ${colors.orangeBold(String(v))}`
    );
    this.raw(lines.join('\n'));
  }
}

module.exports = { Logger };


