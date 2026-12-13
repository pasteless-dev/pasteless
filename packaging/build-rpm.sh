#!/bin/sh
# Build the .rpm file of pasteless and couldyou (ADR 0040).
#
# Usage: packaging/build-rpm.sh VERSION ARCH
#
# VERSION is for example 0.1.8. ARCH is x86_64 or aarch64. The file is written
# in the root of the repository, as pasteless-VERSION-1.ARCH.rpm.
set -eu

version=${1:?usage: build-rpm.sh VERSION ARCH}
arch=${2:?usage: build-rpm.sh VERSION ARCH}
case $arch in
x86_64) goarch=amd64 ;;
aarch64) goarch=arm64 ;;
*) echo "build-rpm.sh: unknown architecture: $arch" >&2; exit 1 ;;
esac

cd "$(dirname "$0")/.."
root=$PWD
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
src=$tmp/src
mkdir "$src"

# The static build of ADR 0028.
for p in pasteless couldyou; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath -o "$src/$p" "./cmd/$p"
done

# As in build-deb.sh: our terms and our license, then the license of each module
# that is in the programs, and of Go.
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
} >"$src/copyright"

cp examples/sandbox/sandbox.sh "$src/sandbox.sh"
cp packaging/systemd/pasteless-relay.service "packaging/systemd/pasteless-runner@.service" "$src/"

rpmbuild -bb --target "$arch" --define "_topdir $tmp/top" --define "version $version" \
	--define "srcdir $src" packaging/pasteless.spec
cp "$tmp/top/RPMS/$arch/pasteless-$version-1.$arch.rpm" "$root/"
