#!/usr/bin/env bash
# Exit 0 only when the tag of this run still names this run's commit on the server. A re-run keeps the commit of the
# first run, also after the tag was moved or deleted. No answer counts as moved.
set -euo pipefail
tag="refs/tags/$GITHUB_REF_NAME"
refs="$(git ls-remote --exit-code "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" "$tag" "$tag^{}")" || refs=""
# An annotated tag has a second line, TAG^{}, with the commit that it names.
at="$(awk -v t="$tag" '$2 == t && !c {c = $1} $2 == t "^{}" {c = $1} END {print c}' <<<"$refs")"
if [ -z "$at" ] || [ "$at" != "$GITHUB_SHA" ]; then
  echo "refused: this run is of $GITHUB_SHA, but $GITHUB_REF_NAME is at ${at:-(no answer)}; start a new run on the tag" >&2
  exit 1
fi
