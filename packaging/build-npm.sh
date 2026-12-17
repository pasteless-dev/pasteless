#!/bin/sh
# Build the npm package of couldyou: one package with the static binaries of
# four targets (ADR 0028) and a launcher. It has no install script.
#
# Usage: packaging/build-npm.sh VERSION
#
# VERSION is a semver version, for example 0.1.0. The file couldyou-VERSION.tgz
# is written in the root of the repository.
set -eu

version=${1:?usage: build-npm.sh VERSION}

cd "$(dirname "$0")/.."
out=$PWD
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pkg=$tmp/package
install -d -m 755 "$pkg/bin"

# The static build of ADR 0028, for each target. npm names them os-cpu.
for t in linux-amd64:linux-x64 linux-arm64:linux-arm64 darwin-amd64:darwin-x64 darwin-arm64:darwin-arm64; do
	go=${t%:*}
	node=${t#*:}
	install -d -m 755 "$pkg/bin/$node"
	CGO_ENABLED=0 GOOS=${go%-*} GOARCH=${go#*-} go build -trimpath -ldflags=-s \
		-o "$pkg/bin/$node/couldyou" ./cmd/couldyou
done

cat >"$pkg/bin/couldyou.js" <<'EOT'
#!/usr/bin/env node
// Start the couldyou binary of this platform. Same arguments, same streams, same exit code.
"use strict";
const { spawnSync } = require("node:child_process");
const { join } = require("node:path");

const dir = `${process.platform}-${process.arch}`;
const r = spawnSync(join(__dirname, dir, "couldyou"), process.argv.slice(2), { stdio: "inherit" });
if (r.error) {
	const why = r.error.code === "ENOENT" ? `no binary for ${dir}` : r.error.message;
	console.error(`couldyou: ${why}`);
	process.exit(1);
}
if (r.signal) process.kill(process.pid, r.signal);
process.exit(r.status);
EOT
chmod 755 "$pkg/bin/couldyou.js"

cp LICENSE "$pkg/LICENSE"
cp packaging/couldyou-readme.md "$pkg/README.md"
{
	go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' \
		./cmd/couldyou | sort -u |
		while read -r path dir; do
			printf '== %s\n\n' "$path"
			cat "$dir"/LICENSE*
			printf '\n'
		done
	printf '== the Go standard library\n\n'
	cat "$(go env GOROOT)/LICENSE"
} >"$pkg/THIRD-PARTY-LICENSES"

cat >"$pkg/package.json" <<EOT
{
  "name": "couldyou",
  "version": "$version",
  "description": "A tool for agents to request a command execution in a remote environment (client of pasteless)",
  "license": "FSL-1.1-ALv2",
  "homepage": "https://github.com/pasteless-dev/pasteless",
  "repository": { "type": "git", "url": "git+https://github.com/pasteless-dev/pasteless.git" },
  "bin": { "couldyou": "bin/couldyou.js" },
  "os": ["linux", "darwin"],
  "cpu": ["x64", "arm64"],
  "files": ["bin", "LICENSE", "THIRD-PARTY-LICENSES"]
}
EOT

(cd "$tmp" && npm pack --silent --pack-destination "$out" ./package >/dev/null)
