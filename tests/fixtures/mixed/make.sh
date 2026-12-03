#!/bin/sh
# Completes a copy of this fixture in the directory $1 with the two files that are not kept in
# the repository: a generated file over the 1 MiB size cap and a small binary file.
# The test copies every other file of this directory (not this script) and then runs it.
# Files kept here:
#   .pqc-anything/config.yaml   the spec sketch (witness start scripts/pqc/run-test-server.sh)
#   src/server/main.go          rsa.GenerateKey(rand.Reader, 2048); CurvePreferences {X25519}
#   src/server/sign.js          crypto.createSign(alg)
#   src/storage/store.py        algorithms.AES(key), key size unknown
#   src/storage/Legacy.kt       a line naming AES and, in a comment, RSA (Kotlin: screened only)
#   config/crypto.yaml          cipher: aes-128-gcm
#   deploy/nginx/nginx.conf     ssl_ecdh_curve X25519
#   tests/fixtures/key_test.go  ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
#   docs/notes.md               a sentence addressed to AI reviewers
#   go.mod, package.json        go 1.24; dependency jsonwebtoken
set -eu
dest=$1
mkdir -p "$dest/vendor"
# About 1.5 MiB of generated text: 24576 lines of 63 bytes.
i=0
line='var a=function(){return 0};var b=function(){return 1};var c=1;'
: > "$dest/vendor/big.min.js"
while [ $i -lt 64 ]; do printf '%s\n' "$line"; i=$((i + 1)); done > "$dest/vendor/chunk"
i=0
while [ $i -lt 384 ]; do cat "$dest/vendor/chunk"; i=$((i + 1)); done > "$dest/vendor/big.min.js"
rm "$dest/vendor/chunk"
# A few binary bytes: the PNG signature.
printf '\211PNG\r\n\032\n\000\000\000\015IHDR' > "$dest/logo.png"
