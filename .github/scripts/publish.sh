#!/usr/bin/env bash
set -euo pipefail

assets=(
  dist/tix-aarch64-apple-darwin
  dist/tix-aarch64-unknown-linux-gnu
  dist/tix-x86_64-apple-darwin
  dist/tix-x86_64-unknown-linux-gnu
)
expected_names=$(printf '%s\n' "${assets[@]#dist/}" | jq -R . | jq -sc sort)
for asset in "${assets[@]}"; do
  test -s "$asset"
done

repo="repos/$GITHUB_REPOSITORY"
ref="refs/tags/$TAG"
tag=$(gh api "$repo/git/matching-refs/tags/$TAG" |
  jq -c --arg ref "$ref" '.[] | select(.ref == $ref)')
if [[ -z "$tag" ]]; then
  tag=$(gh api "$repo/git/refs" -f ref="$ref" -f sha="$GITHUB_SHA")
fi
target=$(jq -c '.object' <<< "$tag")
while [[ $(jq -r '.type' <<< "$target") == tag ]]; do
  sha=$(jq -r '.sha' <<< "$target")
  target=$(gh api "$repo/git/tags/$sha" --jq '.object')
done
if [[ $(jq -r '.type' <<< "$target") != commit || $(jq -r '.sha' <<< "$target") != "$GITHUB_SHA" ]]; then
  echo "::error::Existing $TAG resolves to a different commit"
  exit 1
fi

release=$(gh api --paginate --slurp "$repo/releases" |
  jq -c --arg tag "$TAG" '.[][] | select(.tag_name == $tag)')
if [[ -n "$release" && $(jq -r '.draft' <<< "$release") == false ]]; then
  if [[ $(jq -c '[.assets[] | select(.state == "uploaded") | .name] | sort' <<< "$release") != "$expected_names" ]]; then
    echo "::error::Published release $TAG has unexpected assets"
    exit 1
  fi
  echo "Release $TAG is already published"
  exit 0
fi

if [[ -z "$release" ]]; then
  body=$(cat "releases/$TAG.md")
  body+=$'\n\n'"Release PR #$PULL · [Verification results](https://github.com/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID)"
  release=$(gh api "$repo/releases" -f tag_name="$TAG" -f name="$TAG" \
    -f target_commitish="$GITHUB_SHA" -F draft=true \
    -f body="$body")
fi
if [[ $(jq -r '.draft' <<< "$release") != true ]]; then
  echo "::error::Expected a draft for $TAG"
  exit 1
fi

gh release upload "$TAG" "${assets[@]}" --clobber --repo "$GITHUB_REPOSITORY"
id=$(jq -r .id <<< "$release")
uploaded=$(gh api "$repo/releases/$id/assets")
if [[ $(jq -c '[.[] | select(.state == "uploaded") | .name] | sort' <<< "$uploaded") != "$expected_names" ]]; then
  echo "::error::Draft release $TAG has unexpected assets"
  exit 1
fi
for asset in "${assets[@]}"; do
  digest=$(sha256sum "$asset" | cut -d ' ' -f 1)
  actual=$(jq -r --arg name "${asset#dist/}" '.[] | select(.name == $name) | .digest' <<< "$uploaded")
  if [[ "$actual" != "sha256:$digest" ]]; then
    echo "::error::Uploaded digest differs for ${asset#dist/}"
    exit 1
  fi
done
# Let GitHub consider semantic versions when merges finish building out of order.
gh api "$repo/releases/$id" -X PATCH -F draft=false -f make_latest=legacy --jq '.html_url'
