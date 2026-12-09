#!/usr/bin/env bash
set -euo pipefail

sources=${CI_APT_SOURCES:-/etc/apt/sources.list.d/ubuntu.sources}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Let the APT download user read the source files.
mkdir "$work/lists" "$work/archives"
chmod 755 "$work" "$work/lists" "$work/archives"

# Use the security mirror for signed metadata. Allow the Azure mirror only for packages.
printf '%s\t%s\n' \
  'http://security.ubuntu.com/ubuntu/' 'priority:1' \
  'http://azure.archive.ubuntu.com/ubuntu/' 'priority:2 type:deb' > "$work/security.list"
sed -E "s|^URIs: http://security\\.ubuntu\\.com/ubuntu/?$|URIs: mirror+file:$work/security.list|" \
  "$sources" > "$work/ubuntu.sources"
chmod 644 "$work/security.list" "$work/ubuntu.sources"

apt_options=(
  -o "Dir::Etc::sourcelist=$work/ubuntu.sources"
  -o 'Dir::Etc::sourceparts=-'
  -o "Dir::State::lists=$work/lists"
  -o "Dir::Cache::archives=$work/archives"
  -o 'Dir::Cache::pkgcache='
  -o 'Dir::Cache::srcpkgcache='
  -o Acquire::Retries=2
  -o Acquire::http::Timeout=15
)
# A mirror can serve an index from a different sync than its signed release.
for attempt in 1 2 3; do
  if timeout --kill-after=5s 3m apt-get "${apt_options[@]}" -o APT::Update::Error-Mode=any update -qq; then
    break
  else
    status=$?
  fi
  if [[ $attempt == 3 ]]; then
    exit "$status"
  fi
  sleep "$((attempt * 2))"
done
export DEBIAN_FRONTEND=noninteractive
timeout --kill-after=5s 15m apt-get "${apt_options[@]}" install \
  -y --no-install-recommends --download-only "$@"
# Record the archive APT authenticated for the package involved in the CI failure.
cups_archives=("$work"/archives/libcups2t64_*.deb)
if [[ -f ${cups_archives[0]} ]]; then
  report_cups=true
  sha256sum "${cups_archives[@]}"
fi
apt-get "${apt_options[@]}" install -y --no-install-recommends --no-download "$@"
if [[ ${report_cups:-false} == true ]]; then
  dpkg-query -W -f='Installed ${Package} ${Version}\n' libcups2t64
fi
