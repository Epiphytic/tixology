#!/usr/bin/env bash
set -euo pipefail
export GH_HOST=github.com

hold() {
  echo "::error::$*" >&2
  exit 1
}

[[ "$GITHUB_REPOSITORY" =~ ^[a-zA-Z0-9_-]+/[a-zA-Z0-9_.-]+$ &&
   "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ &&
   "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ &&
   "$PULL" =~ ^[1-9][0-9]*$ && "$GITHUB_RUN_ID" =~ ^[1-9][0-9]*$ ]] ||
  hold "Invalid phase release identity"

assets=(
  dist/tix-aarch64-apple-darwin
  dist/tix-aarch64-unknown-linux-gnu
  dist/tix-x86_64-apple-darwin
  dist/tix-x86_64-unknown-linux-gnu
  dist/tix-agent-turn.zip
)
expected=$(
  for asset in "${assets[@]}"; do
    test -s "$asset" || exit 1
    digest=$(sha256sum "$asset" | cut -d ' ' -f 1) || exit 1
    size=$(wc -c < "$asset") || exit 1
    jq -nc --arg name "${asset#dist/}" --arg digest "sha256:$digest" --argjson size "$size" \
      '{name:$name,digest:$digest,size:$size}' || exit 1
  done | jq -cS -s 'sort_by(.name)'
)
body=$(cat "releases/$TAG.md")
body+=$'\n\n'"Release PR #$PULL · [Verification results](https://github.com/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID)"
body+=$'\n\n<!-- tixology-apple-attachment-v1 -->'
intent_body="$body"$'\n\n<!-- tixology-release-intent-v1\n'"$expected"$'\n-->'

repo="repos/$GITHUB_REPOSITORY"
ref="refs/tags/$TAG"
read_tag() {
  gh api "$repo/git/matching-refs/tags/$TAG" |
    jq -ce --arg ref "$ref" '[.[] | select(.ref == $ref)] |
      if length > 1 then error("Ambiguous release tag") else .[0] end // ""'
}
check_tag() {
  local target sha
  [[ "$1" != '""' ]] || hold "Tag $TAG is not visible after creation or during readback"
  target=$(jq -c --arg ref "$ref" 'select(.ref == $ref) | .object' <<< "$1")
  for _ in {1..8}; do
    if [[ $(jq -r '.type' <<< "$target") != tag ]]; then
      break
    fi
    sha=$(jq -er '.sha | select(test("^[0-9a-f]{40}$"))' <<< "$target")
    target=$(gh api "$repo/git/tags/$sha" --jq '.object')
  done
  if [[ $(jq -r '.type' <<< "$target") != commit || $(jq -r '.sha' <<< "$target") != "$GITHUB_SHA" ]]; then
    hold "Existing $TAG resolves to a different commit"
  fi
}

tag=$(read_tag)
if [[ "$tag" == '""' ]]; then
  gh api "$repo/git/refs" -f ref="$ref" -f sha="$GITHUB_SHA" >/dev/null
  tag=$(read_tag)
fi
check_tag "$tag"

release=$(gh api --paginate --slurp "$repo/releases" |
  jq -ce --arg tag "$TAG" '[.[][] | select(.tag_name == $tag)] |
    if length > 1 then error("Ambiguous release for tag") else .[0] end // ""')
if [[ "$release" == '""' ]]; then
  release=$(gh api "$repo/releases" -f tag_name="$TAG" -f name="$TAG" \
    -f target_commitish="$GITHUB_SHA" -F draft=true -f body="$intent_body")
fi
id=$(jq -er '.id | select(type == "number" and . > 0 and floor == .)' <<< "$release")

check_release() {
  local release=$1 expected_draft=$2 allow_legacy=${3:-false}
  jq -e --arg tag "$TAG" --arg sha "$GITHUB_SHA" --argjson id "$id" --argjson draft "$expected_draft" '
    .id == $id and .tag_name == $tag and .name == $tag and .target_commitish == $sha
    and .author.login == "github-actions[bot]" and .author.id == 41898282
    and .draft == $draft and .prerelease == false
  ' <<< "$release" >/dev/null || hold "Release identity or publisher differs for $TAG"
  jq -e --arg intent "$intent_body" --arg legacy "$body" --argjson legacy_ok "$allow_legacy" '
    .body == $intent or ($legacy_ok and .body == $legacy)
  ' <<< "$release" >/dev/null || hold "Release publication intent differs for $TAG"
}

read_assets() {
  gh api --paginate --slurp "$repo/releases/$id/assets" |
    jq -ce 'if type == "array" and all(.[]; type == "array") then add // []
      else error("Invalid release asset response") end'
}

check_assets() {
  local observed=$1 complete=$2
  jq -e --argjson expected "$expected" --argjson complete "$complete" '
    (map(.name) | length == (unique | length)) and
    all(.[]; . as $asset | $asset.state == "uploaded" and
      any($expected[]; .name == $asset.name and .digest == $asset.digest and .size == $asset.size)) and
    (if $complete then length == ($expected | length) else true end)
  ' <<< "$observed" >/dev/null || hold "Uploaded digest differs or asset set is invalid for $TAG"
}

draft=$(jq -er '.draft | tostring' <<< "$release")
if [[ "$draft" == false ]]; then
  check_release "$release" false true
  # The independent signer can append one archive after publication.
  # Keep all original digest, count and upload checks for the five build assets.
  observed=$(read_assets | jq -ce '
    [ .[] | select(.name == "tix-macos-developer-id.zip") ] as $apple |
    if (($apple | length) <= 1 and all($apple[];
       .uploader.id == 62965078 and .state == "uploaded" and .size > 0 and
       (.digest | test("^sha256:[a-f0-9]{64}$"))))
    then map(select(.name != "tix-macos-developer-id.zip"))
    else error("Invalid Developer ID attachment") end')
  check_assets "$observed" true
  echo "Release $TAG is already published"
  exit 0
fi
check_release "$release" true
observed=$(read_assets)
check_assets "$observed" false
for asset in "${assets[@]}"; do
  name=${asset#dist/}
  if jq -e --arg name "$name" 'any(.[]; .name == $name)' <<< "$observed" >/dev/null; then
    continue
  fi
  gh api "https://uploads.github.com/$repo/releases/$id/assets" --method POST \
    -H "Content-Type: application/octet-stream" --input "$asset" -f name="$name" >/dev/null
done
observed=$(read_assets)
check_assets "$observed" true
tag=$(read_tag)
check_tag "$tag"
draft_release=$(gh api "$repo/releases/$id")
check_release "$draft_release" true
# Let GitHub consider semantic versions when merges finish building out of order.
gh api "$repo/releases/$id" -X PATCH -F draft=false -f make_latest=legacy >/dev/null
published=$(gh api "$repo/releases/$id")
check_release "$published" false
observed=$(read_assets)
check_assets "$observed" true
tag=$(read_tag)
check_tag "$tag"
jq -er '.html_url' <<< "$published"
