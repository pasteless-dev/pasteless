package couldyou

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/pasteless-dev/pasteless/internal/invite"
	"github.com/pasteless-dev/pasteless/internal/relaynet"
	"github.com/pasteless-dev/pasteless/internal/store"
	"github.com/pasteless-dev/pasteless/protocol"
)

// Config is what Execute needs from its surroundings. A test sets all
// fields.
type Config struct {
	Dir    string           // the requester directory
	Relays []relaynet.Entry // the relays, in the order of PASTELESS_RELAY (ADR 0054)
	Now    func() time.Time // nil: the real clock
	Every  time.Duration    // the time between questions while --join waits
}

// DefaultConfig reads the directory and the relays from the environment.
func DefaultConfig() (Config, error) {
	dir, err := store.RequesterDir()
	if err != nil {
		return Config{}, err
	}
	relays, err := relaynet.List()
	if err != nil {
		return Config{}, err
	}
	return Config{Dir: dir, Relays: relays, Every: time.Second}, nil
}

// Help is the text of `couldyou --help`. An agent reads it.
const Help = `couldyou runs a command on another machine, after a user approves it.

Usage:
  couldyou [--on ID] [--read | --write | --irreversible] [--unhide FILE]...
           [--expose WHAT]... [-t SECONDS] [--why TEXT] [--] COMMAND...
  couldyou --resume ID [-t SECONDS]
  couldyou --join STRING [--name TEXT]
  couldyou --environments

First use. You have not joined yet. Ask the user for an invite string, then run
couldyou --join STRING. Couldyou prints a paragraph: keep it in your instructions.
Then run your commands with couldyou.

Like ssh, couldyou joins the words of COMMAND with spaces. Quote a pipe or a
redirection, or it runs in your own shell: couldyou "kubectl get pods | grep web".

Modes. Say what the command does:
  --read          It only reads. This is the default.
  --write         It changes something, and you can undo the change.
  --irreversible  It changes something that you cannot undo. A user always
                  decides this one.
A wrong declaration gets the request denied.

Where. The command runs in the environment that your user chose for you. --on ID
runs it in another one: ID is the ID of a runner, or its name. Run
couldyou --environments to list them. A name that two environments have is an
error: use the ID, or write ORG/NAME, where ORG is the name of the organization.

Why. Say why you need the command, in one short sentence (at most 128
characters): --why "the login page returns 500, so I check the pods". The user
reads it next to the command, and a command with a reason is easier to approve.
Pasteless does not check it.

Output. The standard output and the standard error of the command come back on
your standard output and standard error. The exit code is the exit code of
the command. Couldyou does not read stdin: put the data in the command, for
example with a here-document.

Limit. Each stream has at most 16 KiB. For more, couldyou shows the first 8 KiB
and the last 8 KiB, with the line "[... N bytes omitted ...]" between them, and
writes the line "couldyou: output truncated" on stderr. The exit code is still
the exit code of the command: look for that line. If you need the middle, run a
command that prints less, for example with grep, head or tail.

Lines of couldyou. When there is no result, couldyou exits with 125 and
writes lines that start with "couldyou: ":
  pending ID     No answer yet. Run: couldyou --resume ID. Do not send the
                 request again.
  declined ID    A user, or the advisor, said no. Nothing ran.
  rejected ...   The request was not run. The text says why.
  withheld ID    The command ran. The output is not shown: it could not be checked.
  ignored ID     The runner stopped. Nothing ran. You can send it again.

Hidden files. Files that hold credentials are hidden from every command: ~/.ssh,
~/.aws, ~/.kube, ~/.netrc, ~/.docker/config.json, shell histories, and the
files .env, .env.*, .envrc, *.tfvars and terraform.tfstate* in the working
directory. The owner of the machine can add more. A hidden file shows a short
notice instead of its content. A command that needs a credential file fails
until you name the file with --unhide.

By default the command has no network (kubectl, curl, ssh and git fetch fail,
also to localhost), sees only its own processes (ps does not show the host),
a read-only /sys, and a minimal /dev with no disks or graphics cards.
Name what the command needs with --expose, and the user sees it in the review:
  --expose network             the network of the machine (kubectl, curl, ssh)
  --expose processes           all processes of the host (ps, top, /proc)
  --expose device:/dev/NAME    one device, for example device:/dev/nvme0n1
A request that exposes a device always waits for the user.

-t SECONDS is the time to wait for an answer (default 90, at most 3600).
`

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// Execute runs couldyou with the arguments after the program name. It
// returns the exit code.
func Execute(args []string, stdout, stderr io.Writer, cfg Config) int {
	code, err := execute(args, stdout, stderr, cfg)
	if err != nil {
		var f *Failure
		text := err.Error()
		if errors.As(err, &f) {
			text = f.Text
		}
		fmt.Fprintf(stderr, "couldyou: %s\n", text)
		return NoResult
	}
	return code
}

func execute(args []string, stdout, stderr io.Writer, cfg Config) (int, error) {
	fs := flag.NewFlagSet("couldyou", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	on := fs.String("on", "", "")
	rd, wr, irr := fs.Bool("read", false, ""), fs.Bool("write", false, ""), fs.Bool("irreversible", false, "")
	var unhide, expose stringList
	fs.Var(&unhide, "unhide", "")
	fs.Var(&expose, "expose", "")
	secs := fs.Int("t", 0, "")
	why := fs.String("why", "", "")
	resume := fs.String("resume", "", "")
	joinStr := fs.String("join", "", "")
	name := fs.String("name", "", "")
	envs := fs.Bool("environments", false, "")
	help := fs.Bool("help", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			*help = true
		} else {
			return 0, fail("%v (see couldyou --help)", err)
		}
	}
	if *help {
		fmt.Fprint(stdout, Help)
		return 0, nil
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	rest := fs.Args()

	actions := 0
	for _, b := range []bool{len(rest) > 0, set["resume"], set["join"], *envs} {
		if b {
			actions++
		}
	}
	if actions != 1 {
		return 0, fail("give one command, or one of --resume, --join and --environments (see couldyou --help)")
	}
	isRun := len(rest) > 0
	if !isRun && (set["on"] || set["read"] || set["write"] || set["irreversible"] || set["unhide"] || set["expose"] || set["why"]) {
		return 0, fail("the options --on, --read, --write, --irreversible, --unhide, --expose and --why are for a command")
	}
	if set["name"] && !set["join"] {
		return 0, fail("--name is for --join")
	}
	if set["t"] && (*secs < 1 || *secs > MaxWait) {
		return 0, fail("-t must be between 1 and %d", MaxWait)
	}

	cl := &Client{Dir: cfg.Dir, Relays: cfg.Relays, Now: cfg.Now}
	defer cl.Close()

	switch {
	case isRun:
		modes := map[protocol.Mode]bool{protocol.ModeRead: *rd, protocol.ModeWrite: *wr, protocol.ModeIrreversible: *irr}
		var mode protocol.Mode
		for m, chosen := range modes {
			if !chosen {
				continue
			}
			if mode != "" {
				return 0, fail("give only one of --read, --write and --irreversible")
			}
			mode = m
		}
		wait := DefaultWait
		if set["t"] {
			wait = *secs
		}
		res, err := cl.Run(RunOptions{Env: *on, Command: strings.Join(rest, " "), Mode: mode,
			Unhide: unhide, Expose: expose, Why: *why, Wait: time.Duration(wait) * time.Second})
		if err != nil {
			return 0, err
		}
		return Render(res, stdout, stderr), nil

	case set["resume"]:
		wait := DefaultWait
		if set["t"] {
			wait = *secs
		}
		res, err := cl.Resume(*resume, time.Duration(wait)*time.Second)
		if err != nil {
			return 0, err
		}
		return Render(res, stdout, stderr), nil

	case set["join"]:
		iv, err := invite.Parse(*joinStr)
		if err != nil {
			return 0, fail("bad invite: %v", err)
		}
		who := *name
		if who == "" {
			who = DefaultName()
		}
		wait := DefaultJoinWait
		if set["t"] {
			wait = *secs
		}
		every := cfg.Every
		if every <= 0 {
			every = time.Second
		}
		if err := cl.Join(iv, who, time.Duration(wait)*time.Second, every); err != nil {
			return 0, err
		}
		fmt.Fprintf(stdout, "Joined as %q. Put this paragraph in the instructions of your agent:\n\n%s", who, Paragraph)
		return 0, nil

	default: // --environments
		list, err := cl.Environments()
		if err != nil {
			return 0, err
		}
		for _, e := range list {
			state := "offline"
			if e.Online {
				state = "online"
			}
			name := ""
			if e.Name != "" {
				name = " " + e.Name // after the ID and the state, which stay the first two words
			}
			fmt.Fprintf(stdout, "%s %s%s\n", e.Env, state, name)
		}
		return 0, nil
	}
}
