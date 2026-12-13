#!/bin/sh
# Build the .deb file of pasteless and couldyou (ADR 0033).
#
# Usage: MAINTAINER='Name <address>' packaging/build-deb.sh VERSION ARCH
#
# VERSION is a Debian version, for example 0.0.1. ARCH is amd64 or arm64.
# The file is written in the root of the repository.
set -eu

version=${1:?usage: build-deb.sh VERSION ARCH}
arch=${2:?usage: build-deb.sh VERSION ARCH}
: "${MAINTAINER:?set MAINTAINER to 'Name <address>'}"
case $arch in
amd64 | arm64) ;;
*) echo "build-deb.sh: unknown architecture: $arch" >&2; exit 1 ;;
esac

cd "$(dirname "$0")/.."
out=$PWD/pasteless_${version}_${arch}.deb
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pkg=$tmp/pkg
doc=$pkg/usr/share/doc/pasteless
install -d -m 755 "$pkg/DEBIAN" "$pkg/usr/bin" "$doc"

# The static build of ADR 0028.
for p in pasteless couldyou; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$pkg/usr/bin/$p" "./cmd/$p"
	chmod 755 "$pkg/usr/bin/$p"
done

# Our terms and our license, then the license of each module that is in the programs, and of Go.
{
	cat packaging/copyright
	printf '\n== Pasteless\n\n'
	cat LICENSE
	go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' \
		./cmd/pasteless ./cmd/couldyou | sort -u |
		while read -r path dir; do
			printf '\n== %s\n\n' "$path"
			cat "$dir"/LICENSE*
		done
	printf '\n== the Go standard library\n\n'
	cat "$(go env GOROOT)/LICENSE"
} >"$doc/copyright"
chmod 644 "$doc/copyright"

# An example, and not a program: it is not executable (design 3.5).
install -D -m 644 examples/sandbox/sandbox.sh "$doc/examples/sandbox.sh"

# The units of the user (design 2.1, 2.4). The package enables and starts none.
install -D -m 644 packaging/systemd/pasteless-relay.service \
	"$pkg/usr/lib/systemd/user/pasteless-relay.service"
install -D -m 644 "packaging/systemd/pasteless-runner@.service" \
	"$pkg/usr/lib/systemd/user/pasteless-runner@.service"

cat >"$pkg/DEBIAN/control" <<EOT
Package: pasteless
Version: $version
Architecture: $arch
Maintainer: $MAINTAINER
Depends: bubblewrap
Section: utils
Priority: optional
Homepage: https://github.com/pasteless-dev/pasteless
Description: approval of the commands that an agent runs
 Pasteless runs the commands of an agent in a sandbox, after a person
 approves them. This package has pasteless (the runner and the approval
 UI) and couldyou (the client, for the sandbox of the agent).
EOT

dpkg-deb --root-owner-group --build "$pkg" "$out"
