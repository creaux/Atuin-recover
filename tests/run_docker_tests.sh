#!/usr/bin/env bash
# Build the sandbox and run all round-trip tests inside it.
# The host's real atuin data dir is never mounted. Only this project directory is,
# read-only; if records.db + key sit next to atuin_recover.py they are tested too.
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -q -t atuin-recover-sandbox -f docker/Dockerfile . >/dev/null
docker run --rm -v "$PWD:/work:ro" atuin-recover-sandbox bash /work/tests/roundtrip_in_container.sh
