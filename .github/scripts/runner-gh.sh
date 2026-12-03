#!/usr/bin/env bash
set -euo pipefail

archive=gh_2.106.0_linux_amd64
digest=a476449fa9625413c54a3734eded62e9e480e49f421ff08e7f3b3879c059a033
tools=$(mktemp -d "$RUNNER_TEMP/gh.XXXXXXXX")
curl --proto '=https' --tlsv1.2 -fsSL --retry 3 \
  "https://github.com/cli/cli/releases/download/v2.106.0/$archive.tar.gz" \
  -o "$tools/$archive.tar.gz"
printf '%s  %s\n' "$digest" "$tools/$archive.tar.gz" | sha256sum --check --status
tar -xzf "$tools/$archive.tar.gz" -C "$tools" "$archive/bin/gh"
printf '%s\n' "$tools/$archive/bin" >> "$GITHUB_PATH"
