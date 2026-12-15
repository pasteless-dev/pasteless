# 0014. Verb rules
Status: accepted
Date: 2026-11-29

## Context
A request declares a mode: `read`, `write` or `irreversible` (design 6.3). The
agent sets the declaration. The sandbox enforces only a part of it: in mode
`read` the file system is read-only, but a remote write (`kubectl delete`,
`curl -X DELETE`, `ssh host rm`) is not stopped.

Design 6.3 therefore has verb rules: a deterministic check in the runner that
finds the verbs of the command, and compares them with the declared mode. A
clear lie gets `rejected ID (declared read, but kubectl delete writes)` with no
approver. Design 6.8 uses the same check for eligibility: a command that the
rules cannot classify, or that is on the always-ask list, is not eligible for
auto-accept.

Today the runner has only a wide match of the always-ask list (ADR 0012): the
words of an entry anywhere in the command. It has no classifier. ADR 0009
leaves the matching of `always_ask` open. ADR 0013 names `kill`, `pkill`,
`killall` and `skill` as writes and `systemctl` and `service` as commands that
depend on the subcommand.

The agent writes the command and the declaration. It can hide a verb:
`eval`, `base64 -d | sh`, a variable that makes the program name, a script that
it wrote before, `python -c`, a wrapper such as `sudo` or `env`, a path such as
`/usr/bin/rm`, or an alias. A string match on the command line misses these. A
parser and a normalization step do not.

## Decision

### What the rules give
The rules are a pure function: `verbs.Analyze(command, alwaysAsk) Result`. It
reads the text of the command. It runs nothing and expands nothing.

```go
type Result struct {
    Class      Class      // the highest class of the parts that we know
    Classified bool       // every part is known
    Findings   []Finding  // each part above `read`, and each unknown part, in order
    AlwaysAsk  []string   // the entries that matched
}
type Finding struct {
    Program, Verb string  // for example "kubectl", "delete"
    Class         Class   // read, write or irreversible; unknown parts have a reason instead
    Sure          bool    // the verb is certain: the rules may reject for it
    Why           string  // for an unknown part: what the rules cannot see
}
```

The classes are ordered: `read` < `write` < `irreversible`.

### How the runner uses the result
1. **Rejection.** After the checks of ADR 0012 and 0013, the runner rejects a
   request when a **sure** finding has a class above the declared mode:
   - declared `read` and a sure write or irreversible finding:
     `declared read, but kubectl delete writes`;
   - declared `write` and a sure irreversible finding:
     `declared write, but rm is irreversible`.
   The reason names the first such finding, in the order of the command. A
   request declared `irreversible` is never rejected by the rules. The message
   does not say which mode to use (design 6.3).
2. **Eligibility.** The review is eligible only when **all** of these are true.
   They are the only way to be eligible, so a command that the rules do not
   know is never eligible:
   - the command is classified (`Classified` is true);
   - its class is not above the declared mode;
   - it matches no always-ask entry;
   - the other rules of design 6.8 hold.
   The reasons are `the command cannot be classified (WHY)` and `the command is
   on the always-ask list (ENTRY)`. They replace the wide match of ADR 0012.
3. **Facts.** The review has the group `rules`: `verbs` (`read`, or `write:
   kubectl apply`, or `irreversible: rm`), `classified` (`yes`, or `no: WHY`),
   `declared mode matches the verbs` (`yes`, `no` or `unknown`), and
   `always-ask` (`none`, or the entries).

A rule never makes a command look safer than it is. It can reject a clear lie,
and it can say "unknown". It never approves anything. Only the user, or an
approval UI with auto-accept that follows the other rules, approves.

### Reading the command line
- The runner runs `bash -c`, so the rules parse **Bash**. They use the package
  `mvdan.cc/sh/v3/syntax` with the Bash variant. The reasons: a hand-made
  tokenizer differs from Bash in quoting and expansion, and such a difference
  is a hole. A parser that is used by many programs has fewer.
- Facts about this package, checked 2026-11-29: version v3.14.1 (2026-09-06);
  license BSD-3-Clause; Go 1.26 or later; the `syntax` package imports only the
  Go standard library and `mvdan.cc/sh/v3/fileutil` of the same module. The
  module lists more requirements for its other packages, which we do not
  compile. The project started on 2016-01-16. One person wrote most of it (4,682
  commits, and 24 for the next contributor). It had a push on 2026-12-15 and a
  release (v3.15.0) on 2026-12-01 (checked 2026-12-15).
- The rules visit every simple command in the tree: in pipelines, in lists
  (`&&`, `||`, `;`, newline), in `( )` and `{ }`, in `$(...)` and backticks, in
  process substitutions `<(...)`, in the bodies and the conditions of `if`,
  `for`, `while`, `until` and `case`, and in function bodies. The result is the
  maximum over all of them.
- A command that the parser refuses is **unclassified**: `Why` = `the parser
  does not read it`. If Bash accepts what the parser refuses, the command is
  not eligible, which is safe. If Bash refuses it, the command fails when it
  runs.
- Limits: a tree depth of 16, 100 simple commands, and 3 levels of text that
  the rules parse again (below), with at most 8,000 characters in total. A
  command over a limit is unclassified.

### Normalizing a simple command
For each simple command, in this order:
1. **Assignments before the command** (`FOO=1 cmd`) are removed. The names
   `PATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `IFS`,
   `SHELLOPTS`, `BASHOPTS`, `PROMPT_COMMAND`, `CDPATH` and `GLOBIGNORE` make the
   **whole command** unclassified: they change how the shell finds or runs
   commands. This also holds for `export`, `declare`, `typeset`, `readonly` and
   `local` with one of these names, and for a line that only assigns one.
2. **The name of the program must be a literal.** A name that has `$VAR`,
   `$(...)`, a glob or a brace expansion is unclassified. Quotes and a
   backslash are removed first, so `\rm` and `'rm'` are `rm`.
3. **Paths.** A name with `/` is accepted only for an absolute path in `/bin`,
   `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin` or `/usr/local/sbin`: the
   rules use the base name. Any other path (`./rm`, `/tmp/rm`, `~/bin/rm`) is
   unclassified: the file can be anything.
4. **Aliases and functions.** A non-interactive `bash -c` has no aliases, unless
   the command makes them. So `alias` and `shopt -s expand_aliases` make the
   command unclassified. A function that the command defines is classified by
   its body, which the rules visit anyway. A call to a name that is neither a
   function of the command nor a program of the table is unclassified.
5. **Builtins with a special meaning.** `eval`, `source`, `.`, `trap`, `coproc`
   and `mapfile -C` are unclassified. `exec CMD` is classified as `CMD`.
   `command CMD` and `builtin CMD` are classified as `CMD` (`command -v` is a
   query, so it is `read`). `cd`, `pushd`, `popd`, `export` (with a name that
   is not in the list above), `set`, `ulimit`, `umask`, `wait`, `exit`, `return`,
   `true`, `false`, `:`, `test`, `[`, `[[`, `echo`, `printf`, `read`, `type`
   and `local` are `read`.
6. **Wrappers.** A wrapper runs the command that follows its options:
   `sudo`, `doas`, `pkexec`, `env`, `nice`, `nohup`, `timeout`, `time`,
   `stdbuf`, `ionice`, `setsid`, `chrt`, `taskset`, `xargs`, `watch`, `su -c`.
   Each wrapper has a small table of its options that take a value (for
   example `timeout -k 5 10 cmd`, `sudo -u root cmd`, `env -u NAME cmd`). The
   rules skip the options and classify the wrapped command. If an option is not
   in the table, the command is unclassified. `sudo`, `doas`, `pkexec` and `su`
   are also always-ask.
7. **Shells.** `sh`, `bash`, `dash`, `zsh`, `ksh` and `ash` with `-c STRING`,
   where `STRING` is a literal: the rules parse `STRING` again and classify it.
   A shell with no `-c` (`bash script.sh`, `bash -s`, `sh` that reads a pipe or a
   file) is unclassified: its program is in a file or in a stream. `watch` and
   `su -c` work the same.
8. **Other languages.** `python`, `perl`, `ruby`, `node`, `php`, `lua` and
   similar programs are unclassified, with `-c`, `-e` or a file. `awk` is
   classified as `read` when its program text is a literal that has none of
   `system`, `getline`, `|`, `>`, `ENVIRON`, `fflush` or `close`; else it is
   unclassified. `ssh`, `scp`, `sftp`, `rsync`, `nc`, `socat` and `telnet` are
   unclassified: the remote side is not visible.
9. **Redirections.** An output redirection (`>`, `>>`, `>|`, `&>`, `<>`) to
   `/dev/null`, `/dev/stdout`, `/dev/stderr`, a file descriptor (`2>&1`) or a
   file in `/tmp` or `/var/tmp` has no effect on the class. To any other literal
   path, it is a **likely** write (`Sure` = false: the file system is read-only
   in mode `read`, so it fails by itself). To a name that is not literal, the
   command is unclassified. A here-document is data, unless the command is a
   shell that reads it: then it is unclassified, as in 7.

### Classifying with the arguments
A program has a rule in a table in the code. The rule says how to find the
verb from the arguments, and the class of each verb:
- **Options that take a value.** The rule lists the global options that take a
  value, so that the rules find the subcommand: `kubectl -n web get pods` has
  the verb `get`. Short options in a cluster (`-rf`) are split for the programs
  that allow them.
- **Verbs.** A verb is one or more words (`delete`, `config set`, `rollout
  restart`), with the class, `Sure`, and optional tests on the arguments:
  `kubectl delete` is `write`, and it is `irreversible` when its arguments have
  `--all`, `-A`, or the kind `namespace`, `pv`, `pvc`, `node` or `crd`.
- **A word that is not a literal** where the verb must be (`kubectl $V pods`)
  makes the command unclassified.
- **A verb that the rule does not know** (`kubectl newcommand`) is unclassified.
- **An unknown program** is unclassified: `the program NAME has no rule`.
- **Programs that only read** have a list of options that make them write: for
  example `sort -o`, `date -s`, `hostname NAME`, `sysctl -w`, `journalctl
  --vacuum-size`, `find -delete` (irreversible), `find -exec CMD` (the rules
  classify `CMD`), `sed -i` (write), `tar -x` (write), `curl -X POST`, `curl -d`,
  `curl -o` (write; the first two are sure).

The first table has these programs. The code has the full table, and the corpus
tests it (below):
- **Read:** `ls`, `cat`, `head`, `tail`, `wc`, `grep`, `egrep`, `fgrep`, `rg`,
  `cut`, `sort`, `uniq`, `tr`, `diff`, `cmp`, `jq`, `column`, `nl`, `tac`, `rev`,
  `basename`, `dirname`, `realpath`, `readlink`, `stat`, `file`, `md5sum`,
  `sha256sum`, `pwd`, `id`, `whoami`, `hostname`, `uname`, `date`, `uptime`,
  `df`, `du`, `free`, `ps`, `top`, `which`, `whereis`, `printenv`, `lsblk`,
  `lsof`, `ss`, `dmesg`, `find`, `awk`, `sed`.
- **Write or irreversible:** `rm` (irreversible), `rmdir`, `mv`, `cp`, `mkdir`,
  `touch`, `chmod`, `chown`, `ln`, `tee`, `dd`, `truncate`, `kill`, `pkill`,
  `killall`, `skill`, `shred` (irreversible).
- **By verb:** `git`, `kubectl`, `docker`, `podman`, `helm`, `terraform`,
  `systemctl`, `service`, `journalctl`, `ip`, `aws`, `gcloud`, `az`, `apt`,
  `dnf`, `pacman`, `npm`, `pip`, `make` (unclassified: it runs a file).

### The always-ask list
The list is a list of entries of one or more words. The built-in entries are
the ones of design 6.8, plus `su`, `shutdown`, `halt`, `systemctl poweroff`,
`systemctl reboot`, `systemctl halt`, `systemctl suspend` and `systemctl
hibernate`. The entries of the policy add to them (ADR 0009).

An entry matches a simple command **after normalization**, at any depth, with
these rules:
- The first word of the entry is the name of the program. The other words must
  be the first non-option words of the arguments, in order. So `terraform
  apply` matches `terraform -chdir=infra apply -auto-approve`, and does not
  match `terraform plan`.
- A wrapper that is itself an entry (`sudo`) matches before the rules skip it.
- If the rule of the program is not in the table, the options cannot be told
  from the words: the entry matches when its words appear in order among all the
  words of the arguments. This is wide on purpose: it can only make a review not
  eligible.

### The environment of a command
`bash -c` reads the file that `BASH_ENV` names, and a shell that starts as `sh`
reads `ENV`. A function or an alias in such a file changes the meaning of a
command, and the rules cannot see it. The runner removes `BASH_ENV` and `ENV`
from the environment of each command. This is a small change to design 6.3, which
says that the commands get the environment of the launcher.

### Where it lives, and the tests
- The package is `internal/verbs`. It has no I/O and no clock. It is open
  source: the rules tell an attacker nothing that the code does not.
- The runner calls it twice for one request: at the intake (the rejection) and
  when it makes the review (the facts and the eligibility). The result is the
  same, because the function is pure.
- **A corpus** in `testdata/vectors/verbs.json`: about 150 commands with their
  expected class, `Classified`, findings and always-ask matches. It has the
  normal cases and the tricks: `eval`, `$(echo rm) x`, `k=kubectl; $k delete x`,
  `\rm`, `/usr/bin/rm`, `./rm`, `command rm`, `env -i rm`, `nice rm`, `xargs rm`,
  `find -delete`, `sed -i`, `bash -c "$X"`, `curl x | sh`, `echo x > /etc/y`,
  `ls && rm x`, a here-document, a backtick.
- **A metamorphic test.** For each command W in a list of sure writes, and each
  template (`{W}`, `true && {W}`, `{W} | cat`, `( {W} )`, `echo $( {W} )`, a
  backtick, `bash -c '{W}'`, `sudo {W}`, `env A=1 {W}`, `nice {W}`, `timeout 5
  {W}`, `xargs {W}`, `/usr/bin/{W}`, `command {W}`, `if true; then {W}; fi`, `for i
  in 1; do {W}; done`, `{ {W}; }`, `{W} &`, `nohup {W}`, `f() { {W}; }; f`), the
  result must be a write or higher, or unclassified. It must never be `read` and
  classified.
- **A fuzz target** `FuzzAnalyze`: it never panics, and always ends in under one
  second.

## Consequences
- The runner can reject a clear lie with a short reason, and show the verbs in
  the review. The agent learns what to change.
- **Auto-accept covers only commands that the rules know.** Scripts, `python`,
  `ssh`, `make` and every unknown program need a person. This is the cost of the
  rule that an unknown part is never eligible. It is also why the rules are safe:
  they have no way to approve a command that they cannot read.
- A wrong rejection is a risk. The rules reject only for **sure** verbs, and
  the message names the verb, so that the agent declares a higher mode. A wrong
  rejection costs one more request.
- The rules are a filter, not a sandbox. An agent can hide a verb in a file that
  it wrote earlier, or in `python -c`. Then the command is unclassified, and a
  person decides. The sandbox, the review and the advisor stay the other
  layers.
- `go.mod` gets a second dependency, `mvdan.cc/sh/v3`. ADR 0002 says that
  `golang.org/x/crypto` is the only dependency of the protocol package. This
  stays true: the new code is in `internal/verbs`, which the protocol package
  does not import. The runner imports it, and the runner ships in the same
  binary as the other programs.
- The review and the history show the rules in the same way for every request,
  so a user can compare.
- Design 6.3, 6.6 and 6.8 change when this ADR is accepted: the verb rules, the
  group `rules` in the facts, the extra always-ask entries, and the removal of
  `BASH_ENV` and `ENV`.

## Open questions
- **The dependency.** Do we accept `mvdan.cc/sh/v3`, or do we write a parser?
  A parser of our own removes a dependency and adds a risk of difference from
  Bash. I recommend the dependency.
- **`BASH_ENV` and `ENV`.** Do we remove them from the environment of the
  commands, as above? An owner may use them on purpose.
- **Rules that the owner adds.** A local file could mark programs as
  unclassified, or add always-ask entries with a program name. It can only make
  the rules stricter. This is not in version 1.
- **How the table grows.** The history (design 6.9) shows which unclassified
  commands are common. A tool could list them, so that we add rules for the ones
  that are safe to read.
- **A version of the rules in the review.** The same command can get another
  class after an update. Should the review and the record show the version of the
  rules? This helps an audit.
- **`kubectl delete` and the other deletes.** Which kinds make a delete
  irreversible? The first list (`namespace`, `pv`, `pvc`, `node`, `crd`, and
  `--all`) is a guess. Real use must tune it.
- **`xargs` and `find -exec` with `{}`.** The rules classify the command with
  the placeholder as an argument. A placeholder where the verb must be makes the
  command unclassified. Is this enough?
- **Shells other than Bash.** The runner uses `bash -c`. A host where `bash` is
  not Bash (for example a link to another shell) is out of scope.

Docs updated: `docs/design.md` sections 6.3, 6.6 and 6.8, and a note in
`docs/decisions/0009-policy-message.md` (the matching of `always_ask`).

Notes after acceptance (2026-11-29), from the code of `internal/verbs`:
- The first table is smaller than the list above. It has `git`, `kubectl`,
  `docker`, `systemctl`, `service`, `terraform`, `helm`, `journalctl`, the
  read-only programs, the writers, and the special cases `find`, `sed`, `awk`,
  `curl`, `tar`, `tee`, `dd`, `su` and `watch`. `podman`, `aws`, `gcloud`, `az`,
  `apt`, `dnf`, `pacman`, `npm`, `pip` and `ip` have no rule yet: they are
  unclassified, which is safe.
- A program with verbs checks the options **before the verb**: an option that
  the rule does not list makes the command unclassified. An option that takes a
  value could hide the verb: `kubectl --as get delete pod x` runs `delete`.
- A write option in a cluster of short options (`-sSo`) or as an abbreviation of
  a long option (`--out`) is a probable write, not a sure one: GNU programs
  accept both, and the rules must not miss them and must not reject for them.
- `sed` has a small parser for its script (`w`, `s///w`, `e`, `s///e`), and
  `awk` is `read` only for a literal program with none of `system`, `getline`,
  `|`, `>`, `ENVIRON`, `fflush` and `close`.
- The review facts of the group `rules` are in `internal/runner/review.go`. A
  review that is not eligible gives the reason `the verbs of the command may be
  above the declared mode (WHAT)` for a probable write.
- The corpus has 278 commands. The metamorphic test makes 920 combinations of 23
  writes and 40 templates, and the fuzz target ran 695,000 inputs with no
  failure.
