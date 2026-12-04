#!/usr/bin/env node
// Runs the pqc-anything binary of this platform's package with the same arguments, stdin,
// stdout, stderr and exit code. No dependencies.
'use strict';

const { spawnSync } = require('node:child_process');

const PLATFORMS = ['linux-x64', 'linux-arm64', 'darwin-arm64', 'darwin-x64', 'win32-x64'];
const key = `${process.platform}-${process.arch}`;

function fail(message) {
  process.stderr.write(`error: ${message}\n`);
  process.exit(3);
}

if (!PLATFORMS.includes(key)) {
  fail(
    `no pqc-anything binary is built for ${key} (npm packages exist for ${PLATFORMS.join(', ')}); ` +
      'install it with cargo install pqc-anything'
  );
}

const exe = process.platform === 'win32' ? 'pqc-anything.exe' : 'pqc-anything';
let bin;
try {
  bin = require.resolve(`pqc-anything-${key}/bin/${exe}`);
} catch {
  fail(
    `the package pqc-anything-${key} is not installed; reinstall with npm install -g pqc-anything ` +
      'without omitting optional dependencies, or install it with cargo install pqc-anything'
  );
}

const run = spawnSync(bin, process.argv.slice(2), { stdio: 'inherit' });
if (run.error) {
  fail(`could not run ${bin}: ${run.error.message}; reinstall with npm install -g pqc-anything`);
}
if (run.signal) {
  process.kill(process.pid, run.signal);
}
process.exit(run.status ?? 3);
