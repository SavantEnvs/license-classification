#!/usr/bin/env bash
# Runs scan and determine in the license-classification image and writes the step outputs of the action.
#
# The image runs as the runner's user, because git refuses to read a checkout owned by another user, and sees the
# workspace at the same path as the runner does, so that the paths it writes are the paths the outputs report.
set -euo pipefail

fail() {
    echo "::error title=license-classification::$*"
    exit 1
}

workspace=$(realpath -e -- "$GITHUB_WORKSPACE")

# Prints the absolute form of a path relative to the workspace, or returns 1 when it leaves the workspace.
inside_workspace() {
    local resolved
    resolved=$(realpath -m -- "$workspace/$1")
    case "$resolved" in
        "$workspace" | "$workspace"/*) printf '%s\n' "$resolved" ;;
        *) return 1 ;;
    esac
}

tree=$(inside_workspace "$INPUT_PATH") || fail "the path input leaves the workspace: $INPUT_PATH"
evidence=$(inside_workspace "$INPUT_EVIDENCE") || fail "the evidence input leaves the workspace: $INPUT_EVIDENCE"
determination=$(inside_workspace "$INPUT_DETERMINATION") \
    || fail "the determination input leaves the workspace: $INPUT_DETERMINATION"
[ -d "$tree" ] || fail "the path input does not name a directory: $INPUT_PATH"
mkdir -p -- "$(dirname -- "$evidence")" "$(dirname -- "$determination")"

run=(docker run --rm --user "$(id -u):$(id -g)" --volume "$workspace:$workspace" --workdir "$workspace")
offline=("${run[@]}" --network none)

docker image inspect -- "$INPUT_IMAGE" >/dev/null 2>&1 || docker pull --quiet -- "$INPUT_IMAGE" >/dev/null \
    || fail "cannot pull the image $INPUT_IMAGE"

"${offline[@]}" -- "$INPUT_IMAGE" scan --commit="$INPUT_COMMIT" --repository="$INPUT_REPOSITORY" \
    --output="$evidence" -- "$tree" || fail "scan failed"

if [[ "$INPUT_RULESET" =~ ^[a-z0-9][a-z0-9_-]*$ ]] && [ ! -e "$workspace/$INPUT_RULESET" ]; then
    "${offline[@]}" -- "$INPUT_IMAGE" determine --ruleset="$INPUT_RULESET" --output="$determination" -- "$evidence" \
        || fail "determine failed"
else
    ruleset=$(inside_workspace "$INPUT_RULESET") || fail "the ruleset input leaves the workspace: $INPUT_RULESET"
    cache="$RUNNER_TEMP/license-classification-sources"
    mkdir -p -- "$cache"
    cached=(--volume "$cache:$cache" --env "LICENSE_CLASSIFICATION_CACHE_DIR=$cache")
    # Seeds the cache with the data the image carries, so that only sources the image lacks are downloaded.
    "${offline[@]}" "${cached[@]}" --entrypoint cp -- "$INPUT_IMAGE" -R /usr/share/license-classification/sources/. "$cache/" \
        || fail "cannot copy the source data of the image"
    "${run[@]}" "${cached[@]}" -- "$INPUT_IMAGE" fetch -- "$ruleset" || fail "fetch failed"
    "${offline[@]}" "${cached[@]}" -- "$INPUT_IMAGE" determine --ruleset="$ruleset" --output="$determination" \
        -- "$evidence" || fail "determine failed"
fi

{
    echo "evidence=$evidence"
    echo "determination=$determination"
    "${offline[@]}" --entrypoint python -- "$INPUT_IMAGE" -I -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as file:
    determination = json.load(file)
concluded = determination["concluded"]
print("status=" + determination["status"])
print("expression=" + (concluded["expression"] or ""))
print("class=" + (concluded["class"] or ""))
' "$determination"
} >>"$GITHUB_OUTPUT" || fail "cannot read the determination"
