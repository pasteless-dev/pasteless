#!/bin/sh
# Writes rules_gen.go from the default rules of a version of gitleaks (ADR 0031).
# Usage: internal/redact/update.sh v8.30.1
set -eu
version=${1:?usage: update.sh VERSION (for example v8.30.1)}
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL "https://raw.githubusercontent.com/gitleaks/gitleaks/$version/config/gitleaks.toml" -o "$tmp/gitleaks.toml"
curl -fsSL "https://raw.githubusercontent.com/gitleaks/gitleaks/$version/LICENSE" -o "$tmp/LICENSE"
(cd "$here/gen" && go run . "$version" "$tmp/gitleaks.toml" > "$tmp/rules_gen.go")
gofmt -w "$tmp/rules_gen.go"
mv "$tmp/rules_gen.go" "$here/rules_gen.go"
mv "$tmp/LICENSE" "$here/LICENSE-gitleaks"
