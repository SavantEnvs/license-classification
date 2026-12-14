#!/usr/bin/env bash
# Runs scan, review --carry-readings when asked, and determine in the license-classification image and writes the step
# outputs of the action.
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
if [ -n "$INPUT_READINGS_FROM" ]; then
    record=$(inside_workspace "$INPUT_READINGS_FROM") \
        || fail "the readings-from input leaves the workspace: $INPUT_READINGS_FROM"
    [ -f "$record" ] || fail "the readings-from input does not name a file: $INPUT_READINGS_FROM"
    [ "$record" != "$evidence" ] \
        || fail "the readings-from input names the file that the scan writes the evidence to: $INPUT_READINGS_FROM"
fi

# Appends --NAME=PATH to the named array for a config input that is set, after checking that it names a file in the
# workspace; an empty input leaves the image's reference config to apply.
config_option() {
    local -n options=$1
    local name=$2 value=$3 path
    [ -n "$value" ] || return 0
    path=$(inside_workspace "$value") || fail "the $name input leaves the workspace: $value"
    [ -f "$path" ] || fail "the $name input does not name a file: $value"
    options+=("--$name=$path")
}

scan_options=()
config_option scan_options core "$INPUT_CORE"
config_option scan_options scancode "$INPUT_SCANCODE"
config_option scan_options licensee "$INPUT_LICENSEE"
ruleset_options=()
config_option ruleset_options ruleset "$INPUT_RULESET"
mkdir -p -- "$(dirname -- "$evidence")" "$(dirname -- "$determination")"

run=(docker run --rm --user "$(id -u):$(id -g)" --volume "$workspace:$workspace" --workdir "$workspace")
offline=("${run[@]}" --network none)

docker image inspect -- "$INPUT_IMAGE" >/dev/null 2>&1 || docker pull --quiet -- "$INPUT_IMAGE" >/dev/null \
    || fail "cannot pull the image $INPUT_IMAGE"

"${offline[@]}" -- "$INPUT_IMAGE" scan --commit="$INPUT_COMMIT" --repository="$INPUT_REPOSITORY" \
    --output="$evidence" "${scan_options[@]}" -- "$tree" || fail "scan failed"

# fetch writes only the data that the image's data directory lacks, into a cache that outlives the container.
cache="$RUNNER_TEMP/license-classification-sources"
mkdir -p -- "$cache"
cached=(--volume "$cache:$cache" --env "LICENSE_CLASSIFICATION_CACHE_DIR=$cache")
"${run[@]}" "${cached[@]}" -- "$INPUT_IMAGE" fetch "${ruleset_options[@]}" || fail "fetch failed"
if [ -n "$INPUT_READINGS_FROM" ]; then
    "${offline[@]}" "${cached[@]}" -- "$INPUT_IMAGE" review "${ruleset_options[@]}" --carry-readings="$record" \
        -- "$evidence" || fail "the readings of $INPUT_READINGS_FROM were not carried"
fi
"${offline[@]}" "${cached[@]}" -- "$INPUT_IMAGE" determine "${ruleset_options[@]}" --output="$determination" \
    -- "$evidence" || fail "determine failed"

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
