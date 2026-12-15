#!/bin/sh
# Every function runs in at least one test. A function that no test runs is untested or dead: write
# a test, or delete it. test/untested.txt lists the functions that the tests cannot run, with the
# reason. The check fails for a function that is not in the list, and for a line of the list that
# a test now runs. The programs in cmd/ are not checked: only the smoke test runs them.
# Usage: test/untested.sh [PROFILE]   (run it in the root of the repository)
#   PROFILE is the file that `go test -coverpkg=./... -coverprofile=PROFILE ./...` writes. Without
#   it, the script runs the tests. Run it where no test skips, for example with bubblewrap.
set -eu
export LC_ALL=C

mod=github.com/pasteless-dev/pasteless
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
profile=${1:-}
if [ -z "$profile" ]; then
	profile=$tmp/cover.out
	go test -count=1 -coverpkg=./... -coverprofile="$profile" ./... >/dev/null
fi

# "github.com/x/y/file.go:12:<tab>Name<tab>0.0%" becomes "file.go Name". With the line
# number, the list would change with every edit of the file.
go tool cover -func="$profile" | awk '$NF == "0.0%" { split($1, p, ":"); print p[1], $2 }' |
	sed "s|^$mod/||" | grep -v '^cmd/' | sort -u >"$tmp/now" || true
sed 's/ *#.*//' test/untested.txt | grep -v '^$' | sort -u >"$tmp/known" || true

new=$(comm -23 "$tmp/now" "$tmp/known")
stale=$(comm -13 "$tmp/now" "$tmp/known")
if [ -n "$new" ]; then
	echo "no test runs these functions. Write a test, or delete the function:" >&2
	echo "$new" | sed 's/^/  /' >&2
fi
if [ -n "$stale" ]; then
	echo "a test runs these functions now. Remove them from test/untested.txt:" >&2
	echo "$stale" | sed 's/^/  /' >&2
fi
[ -z "$new$stale" ]
