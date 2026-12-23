#!/usr/bin/env bash
# Remove every rawayan-natlab-* container and network. The image stays.
set -euo pipefail
cs=$(docker ps -aq --filter name='^rawayan-natlab-')
[ -z "$cs" ] || docker rm -f $cs >/dev/null
ns=$(docker network ls -q --filter name='^rawayan-natlab-')
[ -z "$ns" ] || docker network rm $ns >/dev/null
