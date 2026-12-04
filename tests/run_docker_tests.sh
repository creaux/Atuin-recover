#!/usr/bin/env bash
# Build the sandbox and run all round-trip tests inside it.
# The host's real atuin data dir is never mounted. Only this project directory is,
# read-only; if records.db + key sit next to atuin_recover.py they are tested too.
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -q -t atuin-recover-sandbox -f docker/Dockerfile . >/dev/null
docker run --rm -v "$PWD:/work:ro" atuin-recover-sandbox bash /work/tests/roundtrip_in_container.sh

# Bare Python, no pip packages at all: only atuin_recover.py + records.db + key in one folder.
if [ -f records.db ] && [ -f key ]; then
  echo "== bare python:3.11.9 (no packages)"
  docker run --rm -v "$PWD:/src:ro" python:3.11.9-slim bash -c '
    set -e
    python -c "import Crypto" 2>/dev/null && { echo "FAIL: Crypto unexpectedly present"; exit 1; }
    mkdir /dest && cp /src/atuin_recover.py /src/records.db /src/key /dest/
    cd / && python /dest/atuin_recover.py -q
    python /dest/atuin_recover.py -q -o /tmp/fast_check --force
    n=$(grep -vc "^#[0-9]*$" /dest/.bash_history)
    [ "$n" -gt 0 ] && echo "PASS: bare python wrote /dest/.bash_history ($n lines), nothing needed but the stdlib"'
fi
