#!/usr/bin/env node
// Writes the npm packages of one release: the launcher package `pqc-anything` and one package
// per platform with its binary.
//
//   node scripts/npm-packages.mjs <version> <bin-dir> <out-dir>
//
// <bin-dir> holds one directory per Rust target, each with the release binary.
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

const TARGETS = [
  ['x86_64-unknown-linux-gnu', 'linux', 'x64'],
  ['aarch64-unknown-linux-gnu', 'linux', 'arm64'],
  ['aarch64-apple-darwin', 'darwin', 'arm64'],
  ['x86_64-apple-darwin', 'darwin', 'x64'],
  ['x86_64-pc-windows-msvc', 'win32', 'x64'],
];

function fail(message) {
  process.stderr.write(`error: ${message}\n`);
  process.exit(3);
}

const [version, binDir, outDir] = process.argv.slice(2);
if (!outDir || !/^\d+\.\d+\.\d+/.test(version)) {
  fail('usage: npm-packages.mjs <version> <bin-dir> <out-dir>; give a version such as 1.2.3 and two directories');
}

const main = JSON.parse(readFileSync(join(root, 'npm/package.json'), 'utf8'));
const write = (dir, pkg) => {
  mkdirSync(join(dir, 'bin'), { recursive: true });
  writeFileSync(join(dir, 'package.json'), JSON.stringify(pkg, null, 2) + '\n');
  copyFileSync(join(root, 'LICENSE'), join(dir, 'LICENSE'));
};

main.version = version;
main.optionalDependencies = {};
for (const [target, os, cpu] of TARGETS) {
  // npm's spam check refuses new names with "win32", so the Windows package says "windows".
  const name = `pqc-anything-${os === 'win32' ? 'windows' : os}-${cpu}`;
  const exe = os === 'win32' ? 'pqc-anything.exe' : 'pqc-anything';
  const from = join(binDir, target, exe);
  if (!existsSync(from)) {
    fail(`${from} is missing, so ${name} has no binary; unpack the ${target} release archive into ${join(binDir, target)}`);
  }
  const dir = join(outDir, name);
  write(dir, {
    name,
    version,
    description: `The ${target} binary of pqc-anything`,
    license: main.license,
    homepage: main.homepage,
    repository: main.repository,
    os: [os],
    cpu: [cpu],
    ...(os === 'linux' ? { libc: ['glibc'] } : {}),
    files: ['bin/'],
  });
  copyFileSync(from, join(dir, 'bin', exe));
  chmodSync(join(dir, 'bin', exe), 0o755);
  main.optionalDependencies[name] = version;
}

const dir = join(outDir, 'pqc-anything');
write(dir, main);
copyFileSync(join(root, 'npm/bin/pqc-anything.js'), join(dir, 'bin/pqc-anything.js'));
chmodSync(join(dir, 'bin/pqc-anything.js'), 0o755);
copyFileSync(join(root, 'README.md'), join(dir, 'README.md'));
