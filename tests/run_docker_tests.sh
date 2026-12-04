#!/usr/bin/env bash
# Build the sandbox and run all round-trip tests inside it.
# The host's real atuin data is never mounted; only ./data/original (a copy) is, read-only.
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -q -t atuin-recover-sandbox -f docker/Dockerfile . >/dev/null
mkdir -p data/out
args=(--rm -v "$PWD:/work:ro" -v "$PWD/data/out:/out")
[ -f data/original/records.db ] && args+=(-v "$PWD/data/original:/backup:ro")
docker run "${args[@]}" atuin-recover-sandbox bash /work/tests/roundtrip_in_container.sh
