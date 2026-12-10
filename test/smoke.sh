#!/bin/sh
# A test of the programs in a real terminal (tmux). It starts `pasteless`, starts a
# runner with the key s, joins an advisor and a requester, approves one command that has
# advice, and quits.
# Usage: test/smoke.sh DIR   (DIR has the programs pasteless and couldyou)
set -eu

bin=$(cd "$1" && pwd)
tmp=$(mktemp -d /tmp/pl.XXXXXX)
run=$tmp/run data=$tmp/data req=$tmp/req work=$tmp/work adv=$tmp/adv
mkdir -m 700 "$run" "$data" "$req" "$work" "$adv"
sock=pl-smoke-$$
export XDG_RUNTIME_DIR=$run

cleanup() {
	tmux -L "$sock" kill-server 2>/dev/null || true
	# The relay, the runner and the advisor are children of the UI: they stop with it (design 7.23).
	pkill -f "pasteless advisor --data-dir $adv" 2>/dev/null || true
	pkill -f "python3 $tmp/model.py" 2>/dev/null || true
	rm -rf "$tmp"
}
trap cleanup EXIT

screen() { tmux -L "$sock" capture-pane -t t -p; }
fail() {
	echo "FAIL: $1"
	echo "--- advisor.log"; cat "$tmp/advisor.log" 2>/dev/null || true
	echo "--- screen"
	screen || true
	exit 1
}

# wait_screen TEXT: wait until the screen shows TEXT (at most 20 seconds).
wait_screen() {
	i=0
	while ! screen | grep -qF -- "$1"; do
		i=$((i + 1))
		[ "$i" -le 200 ] || fail "the screen has no \"$1\""
		sleep 0.1
	done
}

# The advice command is `pasteless advise`. A small server on this machine plays the model.
cat >"$tmp/model.py" <<'EOF'
import http.server, json, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"object": "list", "data": [{"id": "smoke"}]}).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        advice = {"recommendation": "accept", "strength": "strong", "mode_correct": True,
                  "mode_strength": "strong", "explanation": "smoke advice"}
        body = json.dumps({"choices": [{"message": {"content": json.dumps(advice)}}]}).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
port=$((20000 + $$ % 20000))
python3 "$tmp/model.py" "$port" &
url=http://127.0.0.1:$port/v1/chat/completions

tmux -L "$sock" new-session -d -s t -x 150 -y 40 -c "$work" \
	"$bin/pasteless --data-dir $data --url $url; echo EXIT=\$?; sleep 60"

wait_screen "Press s to start one in"
tmux -L "$sock" send-keys -t t s
wait_screen "Started the runner"
wait_screen "Nothing is waiting on"
pgrep -f "pasteless serve --data-dir $data" >/dev/null || fail "no runner process"

# An advisor joins with an invite of the admin. It starts later.
"$bin/pasteless" invite --advisor --data-dir "$data" >"$tmp/advinvite" 2>&1 &
i=0
until grep -q 'pasteless-invite-v1' "$tmp/advinvite"; do
	i=$((i + 1))
	[ "$i" -le 200 ] || fail "no advisor invite"
	sleep 0.1
done
astr=$(grep -o 'pasteless-invite-v1[^ ]*' "$tmp/advinvite" | head -1)
"$bin/pasteless" join --data-dir "$adv" --name smoke-advisor "$astr" >/dev/null || fail "pasteless join as an advisor"
# The key m asks for the model, makes this machine an advisor of the organization of one user, and starts it.
tmux -L "$sock" send-keys -t t m
wait_screen "Choose the model"
tmux -L "$sock" send-keys -t t Enter
wait_screen "Started the advisor"
[ "$(cat "$data/advisor/model")" = smoke ] || fail "the model was not kept"
sleep 1

# A requester joins with an invite, and asks for one command.
# The answer to the question about the name: enter takes the name that couldyou suggests.
printf '\n' | "$bin/pasteless" invite --data-dir "$data" >"$tmp/invite" 2>&1 &
i=0
until grep -q 'pasteless-invite-v1' "$tmp/invite"; do
	i=$((i + 1))
	[ "$i" -le 200 ] || fail "no invite"
	sleep 0.1
done
str=$(grep -o 'pasteless-invite-v1[^ ]*' "$tmp/invite" | head -1)
HOME=$req XDG_CONFIG_HOME=$req "$bin/couldyou" --join "$str" --name smoke >/dev/null || fail "couldyou --join"
HOME=$req XDG_CONFIG_HOME=$req "$bin/couldyou" --why "smoke test" echo hello-from-tmux >"$tmp/out" 2>&1 &
wait_screen "echo hello-from-tmux"
wait_screen "From the advisor \"$(hostname)\""
wait_screen "smoke advice"
tmux -L "$sock" send-keys -t t a
i=0
until grep -q '^hello-from-tmux$' "$tmp/out" 2>/dev/null; do
	i=$((i + 1))
	[ "$i" -le 200 ] || fail "the command did not run: $(cat "$tmp/out")"
	sleep 0.1
done

# The advisor of the key m stops, and the invited advisor starts. The next request gets its advice
# from the invited advisor.
pkill -f "pasteless advisor --data-dir $data"
"$bin/pasteless" advisor --data-dir "$adv" --advice-command \
	"$bin/pasteless advise --model smoke --url $url" >"$tmp/advisor.log" 2>&1 &
sleep 1
HOME=$req XDG_CONFIG_HOME=$req "$bin/couldyou" --why "smoke test" echo hello-again >"$tmp/out2" 2>&1 &
wait_screen "echo hello-again"
wait_screen 'From the advisor "smoke-advisor"'
wait_screen "smoke advice"
tmux -L "$sock" send-keys -t t a
i=0
until grep -q '^hello-again$' "$tmp/out2" 2>/dev/null; do
	i=$((i + 1))
	[ "$i" -le 200 ] || fail "the second command did not run: $(cat "$tmp/out2")"
	sleep 0.1
done

# q quits, and the runner and the advisor stop with the UI.
tmux -L "$sock" send-keys -t t q
wait_screen "EXIT=0"
i=0
while pgrep -f "pasteless serve --data-dir $data" >/dev/null; do
	i=$((i + 1))
	[ "$i" -le 100 ] || fail "the runner is still running"
	sleep 0.1
done
! pgrep -f "pasteless advisor --data-dir $data" >/dev/null || fail "the advisor is still running"
echo "smoke test: ok"
