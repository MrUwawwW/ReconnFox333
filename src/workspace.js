'use strict';

const path = require('path');
const fsx = require('./utils/fsx');

class Workspace {
  constructor(dir) {
    this.dir = path.resolve(dir);
    fsx.ensureDir(this.dir);
    fsx.ensureDir(path.join(this.dir, 'raw'));
    fsx.ensureDir(path.join(this.dir, 'logs'));
  }

  path(...parts) {
    return path.join(this.dir, ...parts);
  }

  raw(...parts) {
    return path.join(this.dir, 'raw', ...parts);
  }

  exists(...parts) {
    return fsx.exists(this.path(...parts));
  }

  readLines(...parts) {
    return fsx.readLines(this.path(...parts));
  }

  writeLines(relPath, lines) {
    return fsx.writeLines(this.path(relPath), lines);
  }

  readJson(relPath, fallback = null) {
    return fsx.readJson(this.path(relPath), fallback);
  }

  writeJson(relPath, data) {
    return fsx.writeJson(this.path(relPath), data);
  }

  writeRaw(relPath, lines) {
    return fsx.writeLines(this.raw(relPath), lines);
  }

  readRawLines(relPath) {
    return fsx.readLines(this.raw(relPath));
  }
}

function createWorkspace({ domain, baseDir, name, resumePath }) {
  let dir;
  if (resumePath) {
    dir = path.resolve(resumePath);
    if (!fsx.exists(dir)) {
      throw new Error(`Resume workspace not found: ${dir}`);
    }
  } else {
    const root = path.resolve(baseDir || 'output');
    const target = fsx.safeName(domain);
    const folder = name ? fsx.safeName(name) : fsx.timestamp();
    dir = path.join(root, target, folder);
  }
  return new Workspace(dir);
}

module.exports = { Workspace, createWorkspace };
