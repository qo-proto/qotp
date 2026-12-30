#!/usr/bin/env bash
# run.sh open|full [LINKS_AT_ONCE]: run the measurements of jobs.py, by default one link per two cores.
# Finished runs are skipped, so it can be stopped and started again.
cd "$(dirname "${BASH_SOURCE[0]}")"
python3 jobs.py "$1" | xargs -P "${2:-$(($(nproc) / 2))}" -L 1 ./one.sh
echo "finished: $1"
