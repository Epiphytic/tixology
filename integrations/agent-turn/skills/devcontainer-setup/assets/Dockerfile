ARG TARGETARCH
FROM ghcr.io/epiphytic/tixology-ci@sha256:c9b2a8f2074224c8808e58552d40485631021f225555e9a773bb7f0f5874158f AS ci-arm64
FROM ghcr.io/epiphytic/tixology-ci@sha256:527942e4c9b958cee5899ec9d60be6bf2d36951b07beae6602449b6bd9403ed8 AS ci-amd64
FROM ci-${TARGETARCH}
USER root
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
RUN case "$(uname -m)" in \
    aarch64) sha=3d64d37498fc748543dd17ef3ab0c60dd0510c0c65b0fb3f11b149a1475190f9 ;; \
    x86_64) sha=a006b4d1edd3900770ec274be02e8825f8aa82cf7d7e4a5fdbbd768c5c001984 ;; \
    *) exit 1 ;; esac && \
    curl -fsSL --retry 3 "https://github.com/Epiphytic/tixology/releases/download/v1.49.2/tix-$(uname -m)-unknown-linux-gnu" -o /tmp/tix && \
    echo "$sha  /tmp/tix" | sha256sum -c - && install /tmp/tix /usr/local/bin/tix && rm /tmp/tix && \
    ln -s tix /usr/local/bin/tixology
ARG CLOUD=local
RUN case "$CLOUD" in \
    local) ;; \
    gcp) curl -fsSL https://packages.cloud.google.com/apt/doc/apt-key.gpg -o /tmp/cloud-key && \
    echo "3ecc63922b7795eb23fdc449ff9396f9114cb3cf186d6f5b53ad4cc3ebfbb11f  /tmp/cloud-key" | sha256sum -c - && \
    gpg --dearmor -o /usr/share/keyrings/cloud.google.gpg /tmp/cloud-key && rm /tmp/cloud-key && \
    echo "deb [signed-by=/usr/share/keyrings/cloud.google.gpg] https://packages.cloud.google.com/apt cloud-sdk main" >/etc/apt/sources.list.d/google-cloud-sdk.list && \
    apt-get update && apt-get install -y --no-install-recommends google-cloud-cli=596.0.1-0 && rm -rf /var/lib/apt/lists/* && gcloud version ;; \
    *) exit 1 ;; esac
ARG AGENTS="codex claude opencode agy gemini"
RUN install_cli() { \
      curl -fsSL --retry 3 "https://registry.npmjs.org/$1/-/$2.tgz" -o /tmp/pkg.tgz && \
      test "$(openssl dgst -sha512 -binary /tmp/pkg.tgz | openssl base64 -A)" = "$3" && \
      npm install -g --no-audit --no-fund /tmp/pkg.tgz && rm /tmp/pkg.tgz; \
    }; for agent in $AGENTS; do \
    case "$agent" in \
    codex) install_cli @openai/codex codex-0.179.0 lLH1ba5CW1xIqlyMLUttVB/zL+TZ+z+2BpBIJ0aczOooIhiNA+XgDpPiG9PMh4XwKAxFBwl5bPeyoiICYVRtgA== ;; \
    claude) install_cli @anthropic-ai/claude-code claude-code-2.1.332 tvSh6bLvEbd97APD31AnojOrRC3AmcRj5R8sF8QIQitu3x2ucOb1kKmTkGDw41kjva+CGJfpkt+wYouk6yv56Q== ;; \
    gemini) install_cli @google/gemini-cli gemini-cli-0.43.0 NORRWHrI4xMUeiPmLjXV0lH/n+H5Osmjj/2awX7sb1IlHmOYO0WoXnYLrC3+Xyjh7otm0ZHJX8pzaOlGofiZYQ== ;; \
    opencode) \
      case "$(uname -m)" in \
      aarch64) arch=arm64; sha=80cc40d5e38bdd55b70582cb640b94a2f66d336868d3683d1265304119df65b1 ;; \
      x86_64) arch=x64; sha=fea03236fe825c9fcdebe879dc227d88031580656769fb38742ccdd7cce90fa9 ;; esac; \
      curl -fsSL --retry 3 "https://github.com/anomalyco/opencode/releases/download/v2.4.6/opencode-linux-$arch.tar.gz" -o /tmp/tool && \
      echo "$sha  /tmp/tool" | sha256sum -c - && tar -xzf /tmp/tool -C /usr/local/bin opencode && rm /tmp/tool ;; \
    agy) \
      case "$(uname -m)" in \
      aarch64) path=linux-arm/cli_linux_arm64; sha=5c5bdf9015fb5df32726e4e79d87ff19739288135281958f8c79291e2b14421283a454c3933600cc11dc0e4bc905bc62103d09df5b53046604afea968a35d05d ;; \
      x86_64) path=linux-x64/cli_linux_x64; sha=97ce6d696c04f8cc871a92097c043e0f9d092298963a7ec2af8d9b5f72d83dc2b62ebb067fbf2ab8d4d06bbabb91408504dbfd24f93f557fd39d40088cdae971 ;; esac; \
      curl -fsSL --retry 3 "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.2-5702762789470208/$path.tar.gz" -o /tmp/tool && \
      echo "$sha  /tmp/tool" | sha512sum -c - && tar -xzf /tmp/tool -C /tmp antigravity && install /tmp/antigravity /usr/local/bin/agy && rm /tmp/tool /tmp/antigravity ;; \
    *) exit 1 ;; esac || exit 1; done
ENV HOME=/home/ubuntu CARGO_HOME=/home/ubuntu/.cargo npm_config_cache=/home/ubuntu/.npm
USER ubuntu
RUN rustup --version && cargo --version && tix --version && for agent in $AGENTS; do command -v "$agent" || exit 1; done
