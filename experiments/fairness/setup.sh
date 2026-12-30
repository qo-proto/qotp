#!/usr/bin/env bash
# setup.sh: build the link emulator and the benchmark with variant8.patch into $WORK (default /tmp/fairness), and check the machine
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
HERE=$PWD REPO=$(git rev-parse --show-toplevel) WORK=${WORK:-/tmp/fairness}

mkdir -p "$WORK/src"
git -C "$REPO" archive HEAD | tar -x -C "$WORK/src"
patch -s -p1 -d "$WORK/src" < "$HERE/variant8.patch"
(cd "$HERE/linkemu" && go build -o "$WORK/linkemu" .)
(cd "$WORK/src/experiments" && go build -o "$WORK/bench" ./bench/)
echo "built $WORK/linkemu and $WORK/bench from $(git -C "$REPO" log -1 --format='%h %s')"

for tool in ip tc unshare nsenter python3; do command -v $tool > /dev/null || echo "MISSING: $tool"; done
unshare -Urnm true || echo "MISSING: user namespaces without root. In a Docker container: run this on the host, or start the container with --security-opt seccomp=unconfined"
[ "$(sysctl -n net.core.rmem_max)" -ge 4194304 ] || echo "TOO SMALL: run  sudo sysctl -w net.core.rmem_max=4194304 net.core.wmem_max=4194304"
[ "$(sysctl -n net.ipv4.tcp_congestion_control)" = cubic ] || echo "NOT CUBIC: TCP must use cubic to compare with the earlier numbers"
echo "$(nproc) cores, load $(cut -d' ' -f1 /proc/loadavg)"
