'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { commandExists } = require('./utils/run');
const { exists } = require('./utils/fsx');

const IS_WIN = process.platform === 'win32';
const EXE = IS_WIN ? '.exe' : '';

const TOOL_ORDER = [
  'subfinder',
  'assetfinder',
  'httpx',
  'katana',
  'gau',
  'waybackurls',
  'dirsearch',
];

function toolCommand(config, name) {
  const def = config.tools && config.tools[name];
  if (!def || !Array.isArray(def.cmd) || def.cmd.length === 0) {
    return [name];
  }
  return def.cmd.slice();
}

function preferredCandidates(name) {
  if (!IS_WIN) return [];
  const home = os.homedir();
  const local = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const roaming = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const candidates = [];

  if (name === 'dirsearch') {
    const scriptsRoots = [path.join(roaming, 'Python'), path.join(local, 'Programs', 'Python')];
    for (const root of scriptsRoots) {
      let entries = [];
      try {
        entries = fs.readdirSync(root, { withFileTypes: true });
      } catch (_) {
        continue;
      }
      for (const entry of entries) {
        if (!entry.isDirectory() || !/^Python\d/i.test(entry.name)) continue;
        candidates.push(path.join(root, entry.name, 'Scripts', `dirsearch${EXE}`));
      }
    }
    return candidates;
  }

  candidates.push(path.join(home, 'go', 'bin', `${name}${EXE}`));
  candidates.push(path.join(local, 'Programs', 'go', 'bin', `${name}${EXE}`));
  if (process.env.GOBIN) candidates.push(path.join(process.env.GOBIN, `${name}${EXE}`));
  return candidates;
}

function resolveTool(first, name) {
  if (path.isAbsolute(first)) return exists(first) ? first : null;
  const base = path.basename(first).toLowerCase();
  const isDefaultName = base === name.toLowerCase() || base === `${name.toLowerCase()}${EXE}`;
  if (isDefaultName) {
    for (const candidate of preferredCandidates(name)) {
      if (exists(candidate)) return candidate;
    }
  }
  return commandExists(first);
}

function detectTools(config) {
  const result = {};
  for (const name of TOOL_ORDER) {
    const def = (config.tools && config.tools[name]) || {};
    const cmd = toolCommand(config, name);
    const first = cmd[0];
    const resolvedPath = resolveTool(first, name);
    if (resolvedPath) cmd[0] = resolvedPath;
    result[name] = {
      name,
      available: Boolean(resolvedPath),
      cmd,
      path: resolvedPath,
      install: def.install || null,
      url: def.url || null,
    };
  }
  return result;
}

function missingTools(tools) {
  return Object.values(tools)
    .filter((t) => !t.available)
    .map((t) => t.name);
}

module.exports = { TOOL_ORDER, detectTools, missingTools, toolCommand };
