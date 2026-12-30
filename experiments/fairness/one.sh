#!/usr/bin/env bash
# one.sh CODE FLOWS LINK RUN SECONDS: one measurement. CODE: base | var8. FLOWS: alone | tcp | quic | all (QOTP with TCP and QUIC).
# LINK: a name in links.txt. The result goes to experiments/results/variant8/CODE/FLOWS-LINK-RUN; a run that is there is not repeated.
code=$1 flows=$2 link=$3 run=$4 seconds=$5
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
OUT=$HERE/../results/variant8/$code/$flows-$link-$run
[ -f "$OUT/result.json" ] && exit 0
mkdir -p "$OUT"
read -r _ rate delay loss emu < <(grep "^$link " "$HERE/links.txt")
[ $code = var8 ] && export VARIANT8=1
[ $flows-$link = alone-od ] && export QOTP_LOG=1
case $flows in
  alone) args="-only qotp" ;;
  tcp) args="-no-solo -only qotp,tcp" ;;
  quic) args="-no-solo -only qotp,quic" ;;
  all) args="-no-solo" ;;
esac
"$HERE/link.sh" "$OUT" $rate $delay $loss "${emu//,/ }" -- -duration ${seconds}s -runs 1 -dirs upload $args > "$OUT/link.log" 2>&1 ||
  echo "FAILED: $* (see $OUT)"
