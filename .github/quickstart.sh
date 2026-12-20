#!/usr/bin/env bash
# Follows the README in a clean directory, against this checkout: `quickstart.sh api` or `app`.
# `playground` builds what the site's home page gives you to copy, pasted the way it says.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill "${server:-}" 2>/dev/null || true; rm -rf "$work"' EXIT
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$work/target}

# The first `$2` code block under the README heading `$1`.
block() {
  awk -v heading="$1" -v fence="\`\`\`$2" '
    /^```/ && inside { exit }
    inside { print; next }
    /^```/ { code = !code }
    !code && /^#/ { at = ($0 == heading) }
    at && $0 == fence { inside = 1 }
  ' "$repo/README.md" | grep . || { echo "no $2 block under '$1'" >&2; exit 1; }
}

# Build against this checkout, since the README names crates as published.
patch() {
  echo
  echo "[patch.crates-io]"
  for manifest in "$repo"/crates/*/Cargo.toml; do
    dir=$(dirname "$manifest")
    echo "$(basename "$dir") = { path = \"$dir\" }"
  done
}

# Start `$@`, then check each path answers 200.
serves() {
  local paths=$1
  shift
  "$@" &
  server=$!
  for path in $paths; do
    curl -sSf --retry 20 --retry-connrefused --retry-delay 1 -o /dev/null "http://127.0.0.1:3000$path"
    echo "200 $path"
  done
}

cd "$work"
case ${1:?api, app or playground} in
  api)
    cargo new -q --vcs none widgets && cd widgets
    patch >> Cargo.toml
    block "### Just the API" sh > add.sh
    bash -e add.sh
    block "### Just the API" rust > src/main.rs
    cargo build
    serves "/docs /openapi.json /widgets/7" "$CARGO_TARGET_DIR/debug/widgets"
    ;;
  app)
    (cd "$repo" && cargo build -p doxa-cli)
    doxa=$CARGO_TARGET_DIR/debug/doxa
    "$doxa" new hello && cd hello
    patch >> Cargo.toml
    "$doxa" build
    serves "/ /docs /openapi.json /api/greeting?name=Ada" "$CARGO_TARGET_DIR/debug/hello-api"
    ;;
  playground)
    (cd "$repo" && cargo build -p doxa-cli -p site --bins)
    doxa=$CARGO_TARGET_DIR/debug/doxa
    "$doxa" new hello && cd hello
    patch >> Cargo.toml
    sed -i.bak 's/^\(doxa = .*\)\["client"\]/\1["client", "garde"]/; s/^\[dependencies\]/&\
garde = { version = "0.23", features = ["derive"] }/; s/^axum = /async-trait = "0.1"\
&/' api/Cargo.toml
    sed -i.bak 's/\["ui"\]/["ui", "forms"]/' web/Cargo.toml
    playground=$CARGO_TARGET_DIR/debug/playground
    "$playground" . "add list" "add form"
    "$doxa" build
    serves "/ /docs /api/guests" "$CARGO_TARGET_DIR/debug/hello-api"
    kill "$server"
    "$playground" . "title text=\"Hangar\"" "new spaceship crew:u32 armed:bool" "limit crew 9"
    "$doxa" build
    serves "/ /docs /api/spaceships" "$CARGO_TARGET_DIR/debug/hello-api"
    ;;
esac
