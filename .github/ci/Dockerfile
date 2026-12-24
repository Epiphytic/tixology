# Build on the target architecture. These manifest lists include amd64 and arm64.
FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS rust
FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS node
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

LABEL org.opencontainers.image.source="https://github.com/Epiphytic/tixology"
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

RUN apt-get -o Acquire::Retries=3 update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
        build-essential ca-certificates curl dbus-daemon git gnome-keyring gpg gpg-agent jq \
        libsecret-tools libssl-dev openssh-client openssl pkg-config procps python3-cryptography python3-venv \
        python3-yaml sqlite3 xz-utils zstd && \
    rm -rf /var/lib/apt/lists/*

COPY --from=rust /usr/local/rustup/ /opt/rustup/
COPY --from=rust /usr/local/cargo/bin/ /opt/cargo/bin/
COPY --from=node /usr/local/ /opt/node/
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo \
    PATH=/opt/ci/bin:/opt/node/bin:/opt/py/bin:/opt/cargo/bin:${PATH} \
    WRANGLER_SEND_METRICS=false

RUN rustup component add clippy rustfmt && \
    rustup target add wasm32-unknown-unknown && \
    cargo install worker-build --version 0.9.0 --locked --root /opt/ci --jobs 2 && \
    rm -rf /opt/cargo/registry /opt/cargo/git

# npm reads the global config even when a disposable keyring changes HOME.
RUN python3 -m venv --system-site-packages /opt/py && \
    /opt/py/bin/python3 -m pip install --no-cache-dir rdflib==7.4.0 && \
    mkdir -p /opt/node/etc && \
    printf 'cache=/opt/npm-cache\n' > /opt/node/etc/npmrc && \
    npx --yes wrangler@4.170.0 --version

RUN case "$(uname -m)" in \
      x86_64)  sha=178e37c0b0d48f8f95f72b6ea9e1f2c1327be93822dc98de36d25c851dc65c80 ;; \
      aarch64) sha=3665b29aa28a6bf40eb13cbc559a0597822d3cf6c868015de1dacd8372266918 ;; \
      *) exit 1 ;; \
    esac && \
    archive="sccache-v0.21.0-$(uname -m)-unknown-linux-musl" && \
    curl --proto '=https' --tlsv1.2 -fsSL --retry 5 \
      "https://github.com/mozilla/sccache/releases/download/v0.21.0/$archive.tar.gz" -o /tmp/tool && \
    echo "$sha  /tmp/tool" | sha256sum --check && \
    tar -xzf /tmp/tool -C /opt/ci/bin --strip-components=1 "$archive/sccache" && \
    rm /tmp/tool

RUN arch=$(dpkg --print-architecture) && \
    case "$arch" in \
      amd64) sha=a476449fa9625413c54a3734eded62e9e480e49f421ff08e7f3b3879c059a033 ;; \
      arm64) sha=5e8a0c51e1a8345f36bd0b8bb88604b6a5388df16f3ab3e3b9b6d794fa223a67 ;; \
      *) exit 1 ;; \
    esac && \
    archive="gh_2.106.0_linux_$arch" && \
    curl --proto '=https' --tlsv1.2 -fsSL --retry 5 \
      "https://github.com/cli/cli/releases/download/v2.106.0/$archive.tar.gz" -o /tmp/tool && \
    echo "$sha  /tmp/tool" | sha256sum --check && \
    tar -xzf /tmp/tool -C /opt/ci/bin --strip-components=2 "$archive/bin/gh" && \
    rm /tmp/tool

# Only the x64 suite runs Lean. Keep the ARM image small.
ENV TIX_WORKFLOW_LEAN=/opt/lean/bin/lean
RUN if [[ $(uname -m) == x86_64 ]]; then \
      curl --proto '=https' --tlsv1.2 -fsSL --retry 5 \
        https://github.com/leanprover/lean4/releases/download/v4.36.0/lean-4.36.0-linux.tar.zst -o /tmp/lean && \
      echo '2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb  /tmp/lean' | sha256sum --check && \
      mkdir /opt/lean && \
      tar --zstd --no-same-owner -xf /tmp/lean -C /opt/lean --strip-components=1 && \
      rm /tmp/lean; \
    fi
