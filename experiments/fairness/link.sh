#!/usr/bin/env bash
# link.sh OUT RATE DELAY LOSS EMU_ARGS -- CLIENT_ARGS: one emulated link in its own user and network namespaces, no root needed.
# server (srv) -- link emulator (mid) -- client (cli). Everything it writes goes to OUT.
set -euo pipefail
[ -n "${INNER:-}" ] || INNER=1 exec unshare -Urnm "$0" "$@"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd) WORK=${WORK:-/tmp/fairness}
OUT=$1 RATE=$2 DELAY=$3 LOSS=$4 EMU_ARGS=$5; shift 6
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
in_ns() { local ns=$1; shift; nsenter --net=/run/netns/$ns "$@"; } # not "ip netns exec": that mounts /sys, which containers refuse

mkdir -p "$OUT"
mount -t tmpfs tmpfs /run
for ns in srv cli mid; do ip netns add $ns; done
ip link add vsrv netns srv type veth peer name msrv netns mid
ip link add vcli netns cli type veth peer name mcli netns mid
in_ns srv ip addr add 10.9.0.1/24 dev vsrv
in_ns cli ip addr add 10.9.0.2/24 dev vcli
for x in "srv vsrv" "cli vcli" "mid msrv" "mid mcli"; do
  ns=${x% *} dev=${x#* }
  in_ns $ns ip link set $dev up
  in_ns $ns ip link set lo up
  in_ns $ns python3 "$HERE/offload.py" $dev
  in_ns $ns ip link set dev $dev addrgenmode none || true
done

in_ns mid "$WORK/linkemu" -a msrv -b mcli -rate $RATE -delay $DELAY -loss $LOSS $EMU_ARGS > "$OUT/emu.log" 2>&1 & EMU=$!
sleep 0.5
in_ns srv "$WORK/bench" -listen -addr 10.9.0.1 > "$OUT/server.log" 2>&1 &
sleep 1
grep -q READY "$OUT/server.log"
in_ns cli "$WORK/bench" -addr 10.9.0.1 -json "$OUT/result.json" "$@" > "$OUT/report.txt" 2> "$OUT/client.log"
kill -TERM $EMU
wait $EMU || true
