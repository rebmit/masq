#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

go mod vendor -o "$out/vendor"
nix hash path "$out/vendor" > go.mod.sri
