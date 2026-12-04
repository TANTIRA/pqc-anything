#!/bin/sh
# Serves TLS with the group list that deploy/nginx.conf names: `ssl_ecdh_curve A:B;` becomes
# `--groups A,B`. The test fills in the peer, the port and the key paths (outside the repository).
groups=$(sed -n 's/.*ssl_ecdh_curve \([^;]*\);.*/\1/p' deploy/nginx.conf | tr ':' ',')
exec '@TLS_PEER@' serve --listen 127.0.0.1:@WITNESS_PORT@ --cert '@CHAIN@' --key '@KEY@' --groups "$groups"
