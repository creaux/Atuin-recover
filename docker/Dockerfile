# Isolated atuin sandbox: nothing here touches the host's atuin history.
FROM python:3.13-slim-trixie
ARG ATUIN_VERSION=18.26.0
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates sqlite3 \
 && rm -rf /var/lib/apt/lists/* \
 && case "$TARGETARCH" in arm64) A=aarch64;; *) A=x86_64;; esac \
 && curl -fsSL "https://github.com/atuinsh/atuin/releases/download/v${ATUIN_VERSION}/atuin-${A}-unknown-linux-gnu.tar.gz" \
    | tar -xz -C /tmp \
 && install -m755 /tmp/atuin-*/atuin /usr/local/bin/atuin && rm -rf /tmp/atuin-*
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
RUN useradd -m tester
USER tester
WORKDIR /home/tester
# daemon/sync off so the sandbox stays offline and deterministic
RUN mkdir -p ~/.config/atuin && printf 'auto_sync = false\nupdate_check = false\n[sync]\nrecords = true\n[daemon]\nenabled = false\n' > ~/.config/atuin/config.toml
