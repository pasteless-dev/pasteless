# An example: run a command, for example a coding agent, in a podman or docker container
# that follows design section 3.5. Pasteless does not ship a sandbox.
# This file is not executable on purpose. Read it, change it, and run it with sh.
#
# Usage: sh sandbox.sh [ARG...]
#
# The arguments go to the agent: `sh sandbox.sh --resume` runs `AGENT --resume`. The agent is
# the command in the variable AGENT (below). The default is bash, so that you can look around.
#
# The image comes from the Dockerfile in this file: Debian and git. Add your agent to
# it. The builder keeps the layers, so only the first run is slow.
#
# The container sees the current directory (the project) at the same path. Its home
# directory, /home/agent, is a volume of the runtime. There are the login and the
# settings of the agent, and the key of the requester. Each project has its own volume,
# pasteless-NAME-HASH, with the name and a hash of the path of the project. The first time,
# make an invite with `pasteless invite` or the key i of `pasteless`, and join and start the
# agent in one step:
#
#   INVITE=STRING sh sandbox.sh
#
# The container suggests the name of the project as the name of the requester, because it
# has that name as its host name. `pasteless` asks you to confirm the name when the
# invite is used. Use `--name claude@NAME` to suggest another name.
#
# Environment:
#   AGENT            the command of the agent and its options, separated by spaces. For
#                    Claude Code in a container that is the sandbox, use
#                    AGENT="claude --dangerously-skip-permissions". The default is bash
#   INVITE           an invite string: the container joins with it before it starts the agent
#   IMAGE            an image to use, and not the one of this file. It needs couldyou, and the
#                    directory /home/agent with the mode 777, as the Dockerfile below has
#   COULDYOU         a couldyou of the host, to use in place of the one of the image. For
#                    example a build that the repository has, and no release has yet
#   RUNTIME          podman or docker. The default is the first one that is installed
#   RUNTIME_OPTIONS  more options for `podman run` or `docker run`, separated by spaces
#   PROTECT          the paths of the project that are read-only in the container. The
#                    default has the files that the host runs without review, for example
#                    `.envrc`, `.vscode` and `.devcontainer`. Add the files of your agent.
#
# To use this with an agent (Claude Code, opencode, Antigravity):
#   1. Install the agent in the Dockerfile below, and put its command in the line `agent=` below. Claude Code and opencode are npm
#      packages, so add `nodejs npm` to the apt line:
#        RUN npm install -g @anthropic-ai/claude-code    (Claude Code)
#        RUN npm install -g opencode-ai                  (opencode)
#      Antigravity has a CLI, `agy`. Its installer puts the program in ~/.local/bin.
#   2. Log in once for each project: the volume keeps the login and the settings, for
#      any agent. An agent in another project cannot read them. To remove them, run
#      `podman volume rm pasteless-NAME-HASH` (`podman volume ls` shows the names).
#      To share one login between projects, mount a directory of your own with
#      RUNTIME_OPTIONS, for example `--volume $HOME/.config/pasteless-claude:/home/agent/.claude`.
#      Do not mount your real ~/.claude: it has your settings and hooks. An API key can go
#      in with `--env NAME` in RUNTIME_OPTIONS. The agent can read it: use a key for this.
#   3. Protect the files of the project that the agent reads and the host can run, with
#      PROTECT. It replaces the default list, so copy that list and add yours:
#      `.opencode` and `opencode.json` for opencode, `.agents` for Antigravity. The
#      default has `.claude`.
#   4. Tell the agent to run its commands with couldyou. `couldyou --join` prints a short
#      paragraph for that. Put it in the instruction file of the agent: CLAUDE.md for
#      Claude Code, AGENTS.md for opencode.
#   5. The container needs the network, to reach the API of the agent.
# The names and the paths above come from searches on 2026-12-04, and the agents change.
# Check the documentation of your agent, in particular the paths for opencode (settings
# and project files) and for Antigravity (its guides do not agree on the settings path).
#
# What this does not do:
#   - It protects only the paths that exist. The agent can create the others, for example
#     a new `.envrc`, and the host runs it later, with no approval, when you use the same
#     directory on the host. If you do, use a separate clone for the agent.
#   - It does not restrict the network, and it does not give the agent its credentials.
#   - It needs Linux: the container uses the network of the host, and Docker Desktop has a VM.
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
# COULDYOU, a program of the host, is mounted over the couldyou of the image.
couldyou=${COULDYOU:-}
[ -z "$couldyou" ] || [ -x "$couldyou" ] || fail "COULDYOU is not an executable file"

project=$(pwd -P)
name=$(basename "$project" | tr -c 'a-zA-Z0-9_.\n-' -)
home=pasteless-$name-$(printf %s "$project" | sha256sum | cut -c1-12)

# The image.
image=${IMAGE:-}
if [ -z "$image" ]; then
	image=pasteless-sandbox
	"$rt" build --quiet --tag "$image" - >/dev/null <<'EOT' || fail "the build of the image failed"
FROM docker.io/library/debian:stable-slim
# couldyou comes from the apt repository of Pasteless, in the package pasteless. The key
# must have this fingerprint: the build stops if it has not.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git gnupg less \
 && curl -fsSL https://apt.pasteless.dev/pasteless.asc -o /usr/share/keyrings/pasteless.asc \
 && gpg --show-keys --with-colons /usr/share/keyrings/pasteless.asc \
    | grep -q '^fpr:::::::::4D3A81DC3AAB7B8604F723076F11CD2277786C71:' \
 && echo 'deb [signed-by=/usr/share/keyrings/pasteless.asc] https://apt.pasteless.dev/ ./' \
    > /etc/apt/sources.list.d/pasteless.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends pasteless \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -m 777 /home/agent
# Install your agent here (see the top of this file).
EOT
fi

# The agent: edit this line, or set AGENT. It has no quotes inside: a space separates the words.
agent=${AGENT:-bash}

# In the container, a shell joins if there is an invite, and then it runs the agent. The
# agent does not need the invite: it is not in its environment.
set -- "$image" sh -c 'if [ -n "${INVITE:-}" ]; then couldyou --join "$INVITE" || exit; unset INVITE; fi; exec "$@"' sh $agent "$@"
[ -z "${INVITE:-}" ] || set -- --env INVITE "$@"

# The image and the command are in "$@". Each `set --` puts options before them, so
# the options that come later in the list are set first: a mount that is read-only must
# come after the mount that has it.
#
# The files that the host runs without review are read-only (design 3.5).
protect=${PROTECT:-".envrc .devcontainer .vscode .idea .claude .cursor .mcp.json"}
for p in $protect; do
	[ -e "$project/$p" ] && set -- --volume "$project/$p:$project/$p:ro" "$@"
done
# The git directory has the config and the hooks. In a worktree, it is outside the project.
gitdir=$(git -C "$project" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || gitdir=
if [ -n "$gitdir" ]; then
	set -- --volume "$gitdir/config:$gitdir/config:ro" --volume "$gitdir/hooks:$gitdir/hooks:ro" "$@"
	case $gitdir/ in
	"$project"/*) ;;
	*) set -- --volume "$gitdir:$gitdir" "$@" ;;
	esac
fi
# The user of the container is the user of the host, so the files of the project keep their owner.
if [ "$rt" = podman ]; then
	set -- --userns=keep-id "$@"
else
	set -- --user "$(id -u):$(id -g)" "$@"
fi
# SELinux would relabel the directory of the host with :z or :Z. Do not.
if command -v getenforce >/dev/null && [ "$(getenforce)" = Enforcing ]; then
	set -- --security-opt label=disable "$@"
fi

# The container shares the network of the host, so that couldyou reaches the relay on
# 127.0.0.1:7785 (design 2.5). The agent can then reach every service on the loopback of the host.
[ -t 0 ] && [ -t 1 ] && set -- --tty "$@"
exec "$rt" run --rm --interactive \
	--cap-drop ALL --security-opt no-new-privileges \
	--network host \
	${couldyou:+--volume "$couldyou:/usr/local/bin/couldyou:ro"} \
	--hostname "$name" --volume "$home:/home/agent" --env HOME=/home/agent \
	--volume "$project:$project" --workdir "$project" \
	${RUNTIME_OPTIONS:-} "$@"
