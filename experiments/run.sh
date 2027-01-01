#!/usr/bin/env bash
# Compare QOTP with TCP (CUBIC, Reno, BBR) and QUIC (quic-go, quinn, quiche) over emulated links on this machine, and draw
# graphs. Linux only, no root.
#
#   ./run.sh all NAME        setup, all tests six times (about 9 hours with 8 cores), graphs, and an entry NAME in ../Experiments.md
#   ./run.sh quick           setup, one link, one run of 10 s each (about a minute), graphs: does it work here?
#
# The steps of "all":
#   ./run.sh setup           build the programs and say what is missing
#   ./run.sh measure NAME    the tests. Finished runs are skipped, so it can be stopped and started again.
#                            Options after the name: -runs 6, -parallel N, -only "qotp+bbr on od", -list
#   ./run.sh take NAME FROM  after a change to QOTP alone: measure with -only qotp, and take the other tests from
#                            the measurement FROM
#   ./run.sh graphs NAME     graphs and tables of what has been measured so far, in results/NAME
#   ./run.sh record NAME     the entry in ../Experiments.md, with its graphs in records/NAME
#
# What is compared: compare/links.go and compare/jobs.go.
# Nothing else should run on the machine.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
WORK=${WORK:-/tmp/qotp-experiments} # programs and build tools

# fetch URL FILE SHA256: download, and check that it is what was expected
fetch() {
  curl -fsSL -o "$2" "$1"
  echo "$3  $2" | sha256sum --check --quiet
}

# quinn and quiche are written in Rust; quiche brings BoringSSL, which needs cmake, a C++ compiler and libclang.
# What is not installed is downloaded to $WORK, not to the system.
rust_tools() {
  mkdir -p "$WORK"
  if ! command -v cargo > /dev/null; then
    export RUSTUP_HOME=$WORK/rust/rustup CARGO_HOME=$WORK/rust/cargo PATH=$WORK/rust/cargo/bin:$PATH
    if [ ! -x "$CARGO_HOME/bin/cargo" ]; then
      echo "downloading Rust to $WORK/rust"
      local rustup=https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init
      fetch $rustup "$WORK/rustup-init" "$(curl -fsSL $rustup.sha256 | cut -d' ' -f1)"
      chmod +x "$WORK/rustup-init"
      "$WORK/rustup-init" -y -q --profile minimal --no-modify-path > "$WORK/rustup.log" 2>&1
    fi
  fi
  if ! command -v cmake > /dev/null; then
    if [ ! -x "$WORK/cmake/bin/cmake" ]; then
      echo "downloading cmake to $WORK/cmake"
      fetch https://github.com/Kitware/CMake/releases/download/v4.5.2/cmake-4.5.2-linux-x86_64.tar.gz "$WORK/cmake.tar.gz" \
        "$(curl -fsSL https://github.com/Kitware/CMake/releases/download/v4.5.2/cmake-4.5.2-SHA-256.txt | grep ' cmake-4.5.2-linux-x86_64.tar.gz$' | cut -d' ' -f1)"
      mkdir -p "$WORK/cmake"
      tar -xzf "$WORK/cmake.tar.gz" -C "$WORK/cmake" --strip-components=1
    fi
    export PATH=$WORK/cmake/bin:$PATH
  fi
  # the library alone does not find its own headers
  if [ -z "${LIBCLANG_PATH:-}" ] && ! { command -v clang > /dev/null && ldconfig -p | grep -q 'libclang\.so'; }; then
    if [ ! -d "$WORK/libclang" ]; then
      echo "downloading libclang to $WORK/libclang"
      fetch https://files.pythonhosted.org/packages/1d/fc/716c1e62e512ef1c160e7984a73a5fc7df45166f2ff3f254e71c58076f7c/libclang-18.1.1-py2.py3-none-manylinux2010_x86_64.whl \
        "$WORK/libclang.zip" c533091d8a3bbf7460a00cb6c1a71da93bffe148f172c7d03b1c31fbf8aa2a0b
      go run ./compare unzip "$WORK/libclang.zip" "$WORK/libclang"
    fi
    LIBCLANG_PATH=$(dirname "$(find "$WORK/libclang" -name libclang.so)")
    export LIBCLANG_PATH BINDGEN_EXTRA_CLANG_ARGS="-I$(gcc -print-file-name=include)"
  fi
}

setup() {
  local tool peer
  for tool in go ip unshare curl gcc g++; do command -v $tool > /dev/null || { echo "MISSING: $tool"; exit 1; }; done
  unshare -Urn unshare -n true || {
    echo "MISSING: user namespaces without root. In a Docker container: create it with .devcontainer/seccomp.json (a restart is not enough), or run this on the host"
    exit 1
  }
  [ "$(cat /proc/sys/net/core/rmem_max)" -ge 4194304 ] || echo "TOO SMALL: run  sudo sysctl -w net.core.rmem_max=4194304 net.core.wmem_max=4194304"
  grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control || echo "MISSING: TCP BBR. Run  sudo modprobe tcp_bbr  (on the host, if this is a container)"
  command -v rsvg-convert > /dev/null || echo "no rsvg-convert: the graphs are .svg only"

  mkdir -p "$WORK/bin"
  go build -o "$WORK/bin/" ./bench ./linkemu ./compare
  mv "$WORK/bin/bench" "$WORK/bin/qotp-bench"
  rust_tools
  for peer in quinn quiche; do
    echo "building $peer (the first time takes a minute)"
    (cd peers/$peer && cargo build --release --locked --quiet --target-dir "$WORK/cargo-target")
    cp "$WORK/cargo-target/release/$peer-peer" "$WORK/bin/"
  done
  echo "ready: programs in $WORK/bin"
}

command=${1:-} name=${2:-}
case $command in
  all | measure | take | graphs | record) [ -n "$name" ] || { echo "a name is missing: ./run.sh $command NAME"; exit 1; } && shift 2 ;;
esac
compare=$WORK/bin/compare
case $command in
  all)
    setup
    "$compare" measure "$@" "results/$name"
    "$compare" graphs "results/$name"
    "$compare" record "results/$name" "$name" ..
    ;;
  quick)
    setup
    "$compare" measure -runs 1 -seconds 10 -only " on a," results/quick
    "$compare" graphs results/quick
    ;;
  setup) setup ;;
  measure) "$compare" measure "$@" "results/$name" ;;
  take) "$compare" take "results/${1:?the earlier measurement is missing: ./run.sh take NAME FROM}" "results/$name" ;;
  graphs) "$compare" graphs "results/$name" ;;
  record) "$compare" record "results/$name" "$name" .. ;;
  *) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' run.sh; exit 1 ;;
esac
