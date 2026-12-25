'use strict';

const { spawn, spawnSync } = require('child_process');

const MAX_BUFFER = 256 * 1024 * 1024;

function killTree(child) {
  if (!child || !child.pid) return;
  try {
    if (process.platform === 'win32') {
      spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], {
        windowsHide: true,
        stdio: 'ignore',
      });
    } else {
      child.kill('SIGKILL');
    }
  } catch (_) {
    try {
      child.kill();
    } catch (__) {
      /* ignore */
    }
  }
}

/**
 * Run a command described as an argv array.
 * @param {string[]} argv
 * @param {object} opts
 * @returns {Promise<{code:number, stdout:string, stderr:string, timedOut:boolean, error:Error|null, durationMs:number}>}
 */
function runCmd(argv, opts = {}) {
  return new Promise((resolve) => {
    const [cmd, ...args] = argv;
    const started = Date.now();
    if (!cmd) {
      return resolve({
        code: -1,
        stdout: '',
        stderr: 'Empty command',
        timedOut: false,
        error: new Error('Empty command'),
        durationMs: 0,
      });
    }

    let child;
    try {
      child = spawn(cmd, args, {
        cwd: opts.cwd || process.cwd(),
        env: { ...process.env, ...(opts.env || {}) },
        shell: false,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      return resolve({
        code: -1,
        stdout: '',
        stderr: String(err && err.message ? err.message : err),
        timedOut: false,
        error: err,
        durationMs: Date.now() - started,
      });
    }

    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;

    const finish = (code, error) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve({
        code,
        stdout,
        stderr,
        timedOut,
        error: error || null,
        durationMs: Date.now() - started,
      });
    };

    const timer = opts.timeout
      ? setTimeout(() => {
          timedOut = true;
          killTree(child);
        }, opts.timeout)
      : null;

    if (child.stdout) {
      child.stdout.on('data', (chunk) => {
        const s = chunk.toString();
        if (stdout.length < MAX_BUFFER) stdout += s;
        if (typeof opts.onStdout === 'function') {
          try {
            opts.onStdout(s);
          } catch (_) {
            /* ignore */
          }
        }
      });
    }

    if (child.stderr) {
      child.stderr.on('data', (chunk) => {
        const s = chunk.toString();
        if (stderr.length < MAX_BUFFER) stderr += s;
        if (typeof opts.onStderr === 'function') {
          try {
            opts.onStderr(s);
          } catch (_) {
            /* ignore */
          }
        }
      });
    }

    child.on('error', (err) => {
      finish(-1, err);
    });

    child.on('close', (code, signal) => {
      if (timedOut) {
        finish(-1, new Error(`Timed out after ${opts.timeout}ms`));
        return;
      }
      if (signal) {
        finish(-1, new Error(`Terminated by signal ${signal}`));
        return;
      }
      finish(typeof code === 'number' ? code : -1, null);
    });

    if (opts.stdin != null && child.stdin) {
      try {
        child.stdin.write(String(opts.stdin));
        child.stdin.end();
      } catch (_) {
        /* ignore */
      }
    } else if (child.stdin) {
      try {
        child.stdin.end();
      } catch (_) {
        /* ignore */
      }
    }
  });
}

function commandExists(cmd) {
  if (!cmd) return null;
  const finder = process.platform === 'win32' ? 'where' : 'which';
  try {
    const res = spawnSync(finder, [cmd], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 8000,
    });
    if (res.status === 0) {
      const first = String(res.stdout || '')
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean)[0];
      return first || cmd;
    }
  } catch (_) {
    /* ignore */
  }
  return null;
}

module.exports = { runCmd, commandExists, killTree };
