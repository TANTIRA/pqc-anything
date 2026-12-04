#!/usr/bin/env node
// Runs the pqc-anything binary of this platform's package with the same arguments, stdin,
// stdout, stderr and exit code. No dependencies.
'use strict';

const { spawnSync } = require('node:child_process');
const { constants } = require('node:os');

const PLATFORMS = ['linux-x64', 'linux-arm64', 'darwin-arm64', 'darwin-x64', 'win32-x64'];
const key = `${process.platform}-${process.arch}`;
// npm's spam check refuses new names with "win32", so the Windows package says "windows".
const pkg = `pqc-anything-${key.replace(/^win32-/, 'windows-')}`;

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

// The Linux packages hold glibc binaries; on musl (Alpine) npm skips them. Node reports no
// glibc version there.
if (process.platform === 'linux' && !process.report.getReport().header.glibcVersionRuntime) {
  fail(
    'no pqc-anything npm package is built for Linux with musl libc (the Linux packages need glibc); ' +
      'install it with cargo install pqc-anything'
  );
}

const exe = process.platform === 'win32' ? 'pqc-anything.exe' : 'pqc-anything';
let bin;
try {
  bin = require.resolve(`${pkg}/bin/${exe}`);
} catch {
  fail(
    `the package ${pkg} is not installed; reinstall with npm install -g pqc-anything ` +
      'without omitting optional dependencies, or install it with cargo install pqc-anything'
  );
}

const run = spawnSync(bin, process.argv.slice(2), { stdio: 'inherit' });
if (run.error) {
  fail(`could not run ${bin}: ${run.error.message}; reinstall with npm install -g pqc-anything`);
}
if (run.signal) {
  process.kill(process.pid, run.signal);
  // Node ignores some signals (SIGPIPE): exit as a shell reports a death by that signal.
  process.exit(128 + constants.signals[run.signal]);
}
process.exit(run.status ?? 3);
