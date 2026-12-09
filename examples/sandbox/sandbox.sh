# This file demonstrates one of the many ways to setup a coding agent in a
# container for Pasteless. It should not be interpreted as an advice.
# Pasteless does not provide sandboxing since many projects are already
# doing that. It is there for illustrative purposes, so that you can adapt
# it to your needs. IT is not executable, in order to encourage you to
# hand-edit it and make it your own. The intention is for you to copy it
# as e.g. ~/.local/bin/sandbox, make the necessary adjustments,
# and make it executable.
#
# Usage: sh sandbox.sh [ARG...]
#
# The arguments are passed to the agent: `sh sandbox.sh --resume` runs
# `agent --resume`. The agent is the command in the variable `agent`
# (below).  The default is bash, so that you can look around.
#
# The container sees the current directory (the project) at the same path.
# Pasteless does not need this. The same path keeps the absolute paths
# valid: a git worktree names the main repository with one, and the paths
# in the messages of the agent are the paths on the host.
#
# The home directory of the container, /home/agent, is a volume of the
# runtime. There are the login and the settings of the agent, and the key
# of the requester. Each project has its own volume, pasteless-NAME-HASH,
# with the name and a hash of the path of the project.
#
# The first time, the agent has not joined: couldyou says so, and the
# agent asks you for an invite. Make one with `pasteless invite` or the
# key i of `pasteless`, and give it to the agent. It runs `couldyou --join
# STRING`.
#
# The container suggests the name of the project as the name of the
# requester, because it has that name as its host name. `pasteless` asks
# you to confirm the name when the invite is used. Use `--name
# claude@NAME` to suggest another name.
#
# Environment:
#   RUNTIME  podman or docker. The default is the first one that is installed
#
# To use this with an agent (Claude Code, opencode, Antigravity):
#   1. Install the packages that your agent needs. Copy this block to the end
#      of the Dockerfile below, and change the names of the packages. Claude
#      Code and opencode are npm packages, so they need `nodejs npm`:
#        RUN apt-get update \
#         && apt-get install -y --no-install-recommends nodejs npm \
#         && rm -rf /var/lib/apt/lists/*
#   2. Install the agent in the Dockerfile below, after the packages, and put
#      its command in the line `agent=` below:
#        RUN npm install -g @anthropic-ai/claude-code    (Claude Code)
#        RUN npm install -g opencode-ai                  (opencode)
#      Antigravity has a CLI, `agy`. Its installer puts the program in
#      ~/.local/bin.
#   3. Log in once for each project: the volume keeps the login and the
#      settings, for any agent. An agent in another project cannot read them.
#      To remove them, run `podman volume rm pasteless-NAME-HASH`
#      (`podman volume ls` shows the names). To share one login between
#      projects, add a mount of a directory of your own to the last command of
#      this file, for example
#      `--volume $HOME/.config/pasteless-claude:/home/agent/.claude`.
#      Do not mount your real ~/.claude: it has your settings and hooks. An API
#      key can go in with `--env NAME` in the same place. The agent can read
#      it: use a key for this.
#   4. Protect the files of the project that the agent reads and the host can
#      run: add them to the line `protect=` below. For example `.opencode` and
#      `opencode.json` for opencode, `.agents` for Antigravity. The list has
#      `.claude` already.
#   5. Tell the agent to run its commands with couldyou. `couldyou --join`
#      prints a short paragraph for that. Put it in the instruction file of the
#      agent: CLAUDE.md for Claude Code, AGENTS.md for opencode.
#   6. The container needs the network, to reach the API of the agent.
# The names and the paths above come from searches on 2026-12-04, and the
# agents change. Check the documentation of your agent, in particular the paths
# for opencode (settings and project files) and for Antigravity (its guides do
# not agree on the settings path).
#
# What this does not do:
#   - It protects only the paths that exist. The agent can create the others,
#     for example a new `.envrc`, and the host runs it later, with no approval,
#     when you use the same directory on the host. If you do, use a separate
#     clone for the agent.
#   - It does not restrict the network, and it does not give the agent its
#     credentials.
#   - It needs Linux: the container uses the network of the host, and Docker
#     Desktop has a VM.
set -eu

fail() {
	echo "$(basename "$0"): $1" >&2
	exit 1
}

rt=${RUNTIME:-}
for c in podman docker; do
	if [ -z "$rt" ] && command -v "$c" >/dev/null; then
		rt=$c
	fi
done
[ -n "$rt" ] || fail "no podman and no docker"
command -v "$rt" >/dev/null || fail "$rt is not installed"

project=$(pwd -P)
name=$(basename "$project" | tr -c 'a-zA-Z0-9_.\n-' -)
home=pasteless-$name-$(printf %s "$project" | sha256sum | cut -c1-12)

# The image. To use your own, replace this build: the image needs couldyou, and
# the directory /home/agent with the mode 777.
#
# The build uses the cache, so a new version of the package pasteless does not
# arrive by itself. To update couldyou, remove the image and run this file
# again: `podman rmi pasteless-sandbox`. The volume of the home directory stays.
# Update when the pasteless of the host changes its protocol: an old couldyou
# cannot connect to a new relay.
image=pasteless-sandbox
"$rt" build -q -t "$image" - >/dev/null <<'EOT' || fail "the image build failed"
FROM docker.io/library/debian:stable-slim
# couldyou comes from the apt repository of Pasteless, in the package
# pasteless. The key must have this fingerprint: the build stops if it has not.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
    ca-certificates curl git gnupg less \
 && curl -fsSL https://apt.pasteless.dev/pasteless.asc \
    -o /usr/share/keyrings/pasteless.asc \
 && gpg --show-keys --with-colons /usr/share/keyrings/pasteless.asc \
    | grep -q '^fpr:::::::::4D3A81DC3AAB7B8604F723076F11CD2277786C71:' \
 && printf '%s %s\n' 'deb [signed-by=/usr/share/keyrings/pasteless.asc]' \
    'https://apt.pasteless.dev/ ./' > /etc/apt/sources.list.d/pasteless.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends pasteless \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -m 777 /home/agent
# Add the packages and the agent here (steps 1 and 2 at the top of this file).
EOT

# The agent and its options, separated by spaces: there are no quotes inside.
# For Claude Code in a container that is the sandbox, use
# agent="claude --dangerously-skip-permissions".
agent=bash

set -- "$image" $agent "$@"

# The image and the command are in "$@". Each `set --` puts options before
# them, so the options that come later in the list are set first: a mount that
# is read-only must come after the mount that has it.
#
# The files that the host runs without review are read-only (design 3.5). Add
# the files of your agent here (step 4 at the top of this file).
protect=".envrc .devcontainer .vscode .idea .claude .cursor .mcp.json"
for p in $protect; do
	[ -e "$project/$p" ] || continue
	set -- --volume "$project/$p:$project/$p:ro" "$@"
done
# The git directory has the config and the hooks. In a worktree, it is outside
# the project.
gitdir=$(git -C "$project" rev-parse --path-format=absolute \
	--git-common-dir 2>/dev/null) || gitdir=
if [ -n "$gitdir" ]; then
	set -- --volume "$gitdir/config:$gitdir/config:ro" \
		--volume "$gitdir/hooks:$gitdir/hooks:ro" "$@"
	case $gitdir/ in
	"$project"/*) ;;
	*) set -- --volume "$gitdir:$gitdir" "$@" ;;
	esac
fi
# The user of the container is the user of the host, so the files of the project
# keep their owner.
if [ "$rt" = podman ]; then
	set -- --userns=keep-id "$@"
else
	set -- --user "$(id -u):$(id -g)" "$@"
fi
# SELinux would relabel the directory of the host with :z or :Z. Do not.
if command -v getenforce >/dev/null && [ "$(getenforce)" = Enforcing ]; then
	set -- --security-opt label=disable "$@"
fi
[ -t 0 ] && [ -t 1 ] && set -- --tty "$@"

# --network host: couldyou reaches the relay on 127.0.0.1:7785 (design 2.4). The
# agent can then reach every service on the loopback of the host.
exec "$rt" run --rm --interactive \
	--cap-drop ALL --security-opt no-new-privileges \
	--network host \
	--hostname "$name" --volume "$home:/home/agent" --env HOME=/home/agent \
	--volume "$project:$project" --workdir "$project" \
	"$@"
