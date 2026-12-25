#!/usr/bin/env node
'use strict';

const { main } = require('./src/cli');

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code || 0;
  })
  .catch((err) => {
    const colors = require('./src/colors');
    process.stderr.write(colors.red('fatal: ') + (err && err.stack ? err.stack : String(err)) + '\n');
    process.exitCode = 1;
  });
