#!/bin/sh
# The public packages import only the standard library, golang.org/x and other
# public packages. They never import internal/ or a closed repository.
# Usage: test/public.sh   (run it in the root of the repository)
set -eu

mod=github.com/pasteless-dev/pasteless
public="protocol keyring relay"

pkgs=
for p in $public; do
	pkgs="$pkgs ./$p"
done
# The tests are not part of the check: they may import internal/. An error of
# go list stops the script.
deps=$(go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' $pkgs)
allowed="^(golang.org/x/|$mod/($(echo $public | tr ' ' '|'))\$)"
bad=$(echo "$deps" | grep -v '^$' | grep -v -E "$allowed" || true)
if [ -n "$bad" ]; then
	echo "a public package imports a package that is not allowed:" >&2
	echo "$bad" >&2
	exit 1
fi
