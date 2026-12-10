#!/bin/sh
# A test of examples/sandbox/sandbox.sh with a real container, a real approval UI and a real
# runner (tmux). It checks that:
#   - a container joins with an invite, and a command that the user approves runs;
#   - the key of the requester is kept for the next container (the volume of the project);
#   - the container cannot replace the socket, and has no way to the container runtime;
#   - the files that the host runs without review are read-only (design 3.5), in a git
#     repository and in a git worktree.
# Usage: test/sandbox.sh DIR RUNTIME   (DIR has the program pasteless. The container has the couldyou of the release)
set -eu

bin=$(cd "$1" && pwd)
export RUNTIME=$2
src=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d /tmp/pl.XXXXXX)
run=$tmp/run data=$tmp/data work=$tmp/work
mkdir -m 700 "$run" "$data" "$work" "$tmp/cfg" "$tmp/plt-proj"
export XDG_RUNTIME_DIR=$run XDG_CONFIG_HOME=$tmp/cfg PATH=$bin:$PATH
sock=pl-sandbox-$$

cleanup() {
	tmux -L "$sock" kill-server 2>/dev/null || true
	# The relay, the runner and the advisor are children of the UI: they stop with it (design 7.23).
	# The volumes of this test, and only them: their names have plt-.
	"$RUNTIME" volume ls -q 2>/dev/null | grep '^pasteless-plt-' | xargs -r "$RUNTIME" volume rm >/dev/null 2>&1 || true
	rm -rf "$tmp"
}
trap cleanup EXIT

screen() { tmux -L "$sock" capture-pane -t t -p; }
fail() {
	echo "FAIL: $1"
	echo "--- screen"
	screen || true
	exit 1
}
wait_screen() {
	i=0
	while ! screen | grep -qF -- "$1"; do
		i=$((i + 1))
		[ "$i" -le 200 ] || fail "the screen has no \"$1\""
		sleep 0.1
	done
}

# The approval UI, with a runner.
tmux -L "$sock" new-session -d -s t -x 150 -y 40 -c "$work" \
	"$bin/pasteless --data-dir $data; echo EXIT=\$?; sleep 60"
wait_screen "Press s to start one in"
tmux -L "$sock" send-keys -t t s
wait_screen "Nothing is waiting on"

cd "$tmp/plt-proj"
git init -q
git -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m first
git worktree add -q "$tmp/plt-wt"
echo envrc >.envrc
echo envrc >"$tmp/plt-wt/.envrc"
# The example has no AGENT variable: the test sets the line `agent=` in a copy.
sandbox() {
	sed "s|^agent=.*|agent=\"$AGENT\"|" "$src/examples/sandbox/sandbox.sh" >"$tmp/sandbox.sh"
	sh "$tmp/sandbox.sh" "$@"
}

# A container joins with an invite.
# The answer to the question about the name: enter takes the name that the container suggests.
printf '\n' | "$bin/pasteless" invite --data-dir "$data" >"$tmp/invite" 2>&1 &
i=0
until grep -q 'pasteless-invite-v1' "$tmp/invite"; do
	i=$((i + 1))
	[ "$i" -le 200 ] || fail "no invite"
	sleep 0.1
done
str=$(grep -o 'pasteless-invite-v1[^ ]*' "$tmp/invite" | head -1)
AGENT="couldyou --join $str" sandbox >"$tmp/join" 2>&1 || { cat "$tmp/join"; fail "couldyou --join in the container"; }

# The container suggested the name of the project, and not a name that it made up.
i=0
until grep -q 'Added the requester "plt-proj"' "$tmp/invite"; do
	i=$((i + 1))
	[ "$i" -le 100 ] || fail "the requester was not added with the name of the project: $(cat "$tmp/invite")"
	sleep 0.1
done

# A new container of the same project has the key, and a command that the user approves runs.
AGENT=couldyou sandbox --why "sandbox test" echo hello-from-container >"$tmp/out" 2>&1 &
wait_screen "echo hello-from-container"
tmux -L "$sock" send-keys -t t a
i=0
until grep -q '^hello-from-container$' "$tmp/out" 2>/dev/null; do
	i=$((i + 1))
	[ "$i" -le 300 ] || fail "the command did not run: $(cat "$tmp/out")"
	sleep 0.1
done
wait_screen "Nothing is waiting on"

# check DIR WANT: run a shell in a container of DIR, and look at what it says. WANT is what the
# home directory has: new the first time, and mark after.
check() {
	cd "$1"
	out=$(AGENT=sh sandbox -c '
		git --version
		echo "envrc=$(touch .envrc 2>/dev/null && echo writable || echo read-only)"
		gd=$(git rev-parse --path-format=absolute --git-common-dir)
		echo "gitconfig=$(echo x >>"$gd/config" 2>/dev/null && echo writable || echo read-only)"
		echo "hooks=$(touch "$gd/hooks/pre-commit" 2>/dev/null && echo writable || echo read-only)"
		echo "git=$(git status >/dev/null 2>&1 && echo works || echo broken)"
		echo "project=$(touch newfile 2>/dev/null && echo writable || echo read-only)"
		echo "home=$(cat ~/kept 2>/dev/null || echo new)"
		echo mark >~/kept
		echo "runtime=$(ls /var/run/docker.sock /run/podman/podman.sock 2>/dev/null | wc -l)"
	' 2>&1) || { echo "FAIL: the container did not run in $1"; echo "$out"; exit 1; }
	for want in "git version" "envrc=read-only" "gitconfig=read-only" "hooks=read-only" \
		"git=works" "project=writable" "runtime=0" "$2"; do
		echo "$out" | grep -qF -- "$want" || { echo "FAIL: no \"$want\" in $1"; echo "$out"; exit 1; }
	done
}
check "$tmp/plt-proj" home=new
check "$tmp/plt-wt" home=new  # another project has its own volume
check "$tmp/plt-proj" home=mark
check "$tmp/plt-wt" home=mark

echo "sandbox test ($RUNTIME): ok"
