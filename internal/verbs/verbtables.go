package verbs

import "strings"

// A verb program is a program with subcommands (`git`, `kubectl`). Each verb
// has a class. The options before the verb must all be known: an option that
// takes a value could hide the verb (`kubectl --as get delete pods` runs
// `delete`), so an option that is not in the spec makes the command unknown.
type vspec struct {
	opts  *wrapperSpec
	verbs map[string]vverb // the key is one or two words, `delete` or `config set`
}

type vverb struct {
	class  Class
	sure   bool
	refine func(rest []arg) (c Class, sure, known bool)
}

// verb finds the verb of a command, and classifies it.
func (a *analyzer) verb(name string, spec *vspec, rest []arg) {
	i := 0
	for ; i < len(rest); i++ {
		w := rest[i]
		if !w.lit {
			a.unknown(name, "a word that the shell expands is where the verb must be")
			return
		}
		if !strings.HasPrefix(w.s, "-") || len(w.s) == 1 {
			break
		}
		skip, ok := a.option(name, spec.opts, w.s)
		if !ok {
			return
		}
		if skip {
			i++
		}
	}
	if i >= len(rest) {
		return // no verb: the program prints its help
	}
	w1 := rest[i].s
	after := rest[i+1:]
	key := w1
	v, ok := vverb{}, false
	if len(after) > 0 && after[0].lit && !strings.HasPrefix(after[0].s, "-") {
		if v, ok = spec.verbs[w1+" "+after[0].s]; ok {
			key, after = w1+" "+after[0].s, after[1:]
		}
	}
	if !ok {
		if v, ok = spec.verbs[w1]; !ok {
			a.unknown(name, "the verb "+w1+" has no rule")
			return
		}
	}
	c, sure := v.class, v.sure
	if v.refine != nil {
		var known bool
		if c, sure, known = v.refine(after); !known {
			a.unknown(name, "the arguments of "+key+" are not clear")
			return
		}
	}
	a.found(name, key, c, sure)
}

// table builds the verbs of a program.
type table map[string]vverb

func (t table) read(verbs ...string) table {
	for _, v := range verbs {
		t[v] = vverb{class: Read, sure: true}
	}
	return t
}
func (t table) write(verbs ...string) table {
	for _, v := range verbs {
		t[v] = vverb{class: Write, sure: true}
	}
	return t
}
func (t table) irreversible(verbs ...string) table {
	for _, v := range verbs {
		t[v] = vverb{class: Irreversible, sure: true}
	}
	return t
}
func (t table) refined(verb string, c Class, sure bool, f func([]arg) (Class, bool, bool)) table {
	t[verb] = vverb{class: c, sure: sure, refine: f}
	return t
}

// has reports whether one of the options is among the words (exact match, or
// with `=` for a long option).
func has(rest []arg, opts ...string) bool {
	for _, w := range rest {
		if !w.lit {
			continue
		}
		if w.s == "--" {
			return false
		}
		for _, o := range opts {
			if w.s == o || strings.HasPrefix(w.s, o+"=") && len(o) > 2 {
				return true
			}
		}
	}
	return false
}

func firstPositional(rest []arg) (arg, bool) {
	p := positionals(rest)
	if len(p) == 0 {
		return arg{}, false
	}
	return p[0], true
}

// verbPrograms is built at the start of the program, before the init functions
// that use it.
var verbPrograms = map[string]*vspec{
	"kubectl":   kubectlSpec(),
	"git":       gitSpec(),
	"docker":    dockerSpec(),
	"systemctl": systemctlSpec(),
	"terraform": terraformSpec(),
	"helm":      helmSpec(),
}

// ---- kubectl ----

func kubectlSpec() *vspec {
	t := table{}
	t.read("get", "describe", "logs", "top", "explain", "api-resources", "api-versions", "version", "cluster-info",
		"events", "diff", "wait", "auth can-i", "auth whoami", "config view", "config get-contexts",
		"config current-context", "config get-clusters", "config get-users", "rollout status", "rollout history",
		"completion")
	t.write("apply", "create", "patch", "set", "label", "annotate", "taint", "cordon", "uncordon", "drain", "scale",
		"autoscale", "expose", "run", "rollout restart", "rollout undo", "rollout pause", "rollout resume",
		"config set", "config set-context", "config use-context", "config unset", "config set-cluster",
		"config set-credentials", "config rename-context", "config delete-context", "config delete-cluster",
		"config delete-user", "cp", "debug", "certificate approve", "certificate deny")
	t.refined("delete", Write, true, kubectlDelete)
	t.refined("replace", Write, true, func(rest []arg) (Class, bool, bool) {
		if has(rest, "--force") {
			return Irreversible, true, true
		}
		return Write, true, true
	})
	return &vspec{verbs: t, opts: &wrapperSpec{
		flags: set("--insecure-skip-tls-verify", "--disable-compression", "--warnings-as-errors", "--alsologtostderr", "--logtostderr", "--skip-headers", "--skip-log-headers", "--add-dir-header"),
		vals: set("-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-s", "--server", "--token", "--as", "--as-group",
			"--as-uid", "--certificate-authority", "--client-certificate", "--client-key", "--request-timeout", "--cache-dir",
			"--tls-server-name", "--username", "--password", "-v", "--v", "--vmodule", "--profile", "--profile-output"),
	}}
}

// kubectlDelete finds a delete that holds data: a namespace, a volume, a node,
// a custom resource definition, or everything (`--all`).
func kubectlDelete(rest []arg) (Class, bool, bool) {
	if has(rest, "--all", "-A", "--all-namespaces", "--force", "--grace-period=0") {
		return Irreversible, true, true
	}
	if p, ok := firstPositional(rest); ok && p.lit {
		for _, kind := range strings.Split(strings.SplitN(p.s, "/", 2)[0], ",") {
			switch strings.ToLower(kind) {
			case "namespace", "namespaces", "ns", "pv", "persistentvolume", "persistentvolumes", "pvc",
				"persistentvolumeclaim", "persistentvolumeclaims", "node", "nodes", "no", "crd", "crds",
				"customresourcedefinition", "customresourcedefinitions":
				return Irreversible, true, true
			}
		}
	}
	return Write, true, true
}

// ---- git ----

func gitSpec() *vspec {
	t := table{}
	readRefine := func(rest []arg) (Class, bool, bool) {
		if has(rest, "--output") {
			return Write, true, true
		}
		if has(rest, "--ext-diff", "--textconv") {
			return Read, false, false // an external program runs
		}
		return Read, true, true
	}
	for _, v := range []string{"status", "log", "diff", "show", "blame", "ls-files", "ls-tree", "ls-remote", "rev-parse", "rev-list",
		"describe", "shortlog", "grep", "cat-file", "name-rev", "for-each-ref", "show-ref", "merge-base", "count-objects",
		"whatchanged", "diff-tree", "diff-files", "diff-index", "show-branch", "cherry", "range-diff", "version", "help", "fsck"} {
		t.refined(v, Read, true, readRefine)
	}
	t.write("add", "commit", "checkout", "switch", "restore", "merge", "cherry-pick", "revert", "pull", "fetch", "clone",
		"init", "mv", "apply", "am", "rm", "replace")
	t.refined("rebase", Write, true, func(rest []arg) (Class, bool, bool) {
		if has(rest, "-x", "--exec") {
			return Read, false, false
		}
		return Write, true, true
	})
	t.refined("push", Write, true, func(rest []arg) (Class, bool, bool) {
		if has(rest, "--force", "-f", "--force-with-lease", "--delete", "-d", "--mirror", "--prune") {
			return Irreversible, true, true
		}
		for _, w := range positionals(rest) {
			if w.lit && (strings.HasPrefix(w.s, ":") || strings.HasPrefix(w.s, "+")) {
				return Irreversible, true, true
			}
		}
		return Write, true, true
	})
	t.refined("reset", Write, true, func(rest []arg) (Class, bool, bool) {
		if has(rest, "--hard", "--merge", "--keep") {
			return Irreversible, true, true
		}
		return Write, true, true
	})
	t.refined("clean", Irreversible, true, func(rest []arg) (Class, bool, bool) {
		if has(rest, "-n", "--dry-run") {
			return Read, true, true
		}
		return Irreversible, true, true
	})
	t.refined("branch", Write, true, func(rest []arg) (Class, bool, bool) {
		if has(rest, "-D") || has(rest, "--delete") && has(rest, "--force", "-f") {
			return Irreversible, true, true
		}
		if has(rest, "-d", "--delete", "-m", "-M", "--move", "-c", "-C", "--copy", "--set-upstream-to", "-u",
			"--unset-upstream", "--edit-description", "-f", "--force") {
			return Write, true, true
		}
		if len(positionals(rest)) > 0 && !has(rest, "--list", "-l", "--contains", "--merged", "--no-merged", "--points-at") {
			return Write, true, true // a branch is made
		}
		return Read, true, true
	})
	t.refined("tag", Write, true, func(rest []arg) (Class, bool, bool) {
		if has(rest, "-d", "--delete", "-a", "-s", "-f", "--force", "-m", "-F", "-u") {
			return Write, true, true
		}
		if len(positionals(rest)) > 0 && !has(rest, "-l", "--list", "--contains", "--merged", "--no-merged", "--points-at") {
			return Write, true, true
		}
		return Read, true, true
	})
	t.refined("remote", Write, true, func(rest []arg) (Class, bool, bool) {
		p := positionals(rest)
		if len(p) == 0 {
			return Read, true, true
		}
		if !p[0].lit {
			return Read, false, false
		}
		switch p[0].s {
		case "show", "get-url":
			return Read, true, true
		}
		return Write, true, true
	})
	t.refined("config", Write, true, func(rest []arg) (Class, bool, bool) {
		if has(rest, "--get", "--get-all", "--get-regexp", "--list", "-l", "--get-urlmatch", "--show-origin") {
			return Read, true, true
		}
		if has(rest, "--unset", "--unset-all", "--add", "--replace-all", "--edit", "-e", "--rename-section", "--remove-section") {
			return Write, true, true
		}
		if len(positionals(rest)) == 1 {
			return Read, true, true // `git config key` prints a value
		}
		return Write, true, true
	})
	t.refined("stash", Write, true, func(rest []arg) (Class, bool, bool) {
		p := positionals(rest)
		if len(p) == 0 {
			return Write, true, true
		}
		if !p[0].lit {
			return Read, false, false
		}
		switch p[0].s {
		case "list", "show":
			return Read, true, true
		case "drop", "clear":
			return Irreversible, true, true
		}
		return Write, true, true
	})
	t.refined("reflog", Read, true, func(rest []arg) (Class, bool, bool) {
		p := positionals(rest)
		if len(p) > 0 && p[0].lit && (p[0].s == "expire" || p[0].s == "delete") {
			return Irreversible, true, true
		}
		return Read, true, true
	})
	t.refined("gc", Write, true, func(rest []arg) (Class, bool, bool) {
		if has(rest, "--prune") {
			return Irreversible, true, true
		}
		return Write, true, true
	})
	t.irreversible("prune", "filter-branch")
	return &vspec{verbs: t, opts: &wrapperSpec{
		flags: set("--no-pager", "-p", "--paginate", "--bare", "--no-replace-objects", "--literal-pathspecs", "--glob-pathspecs",
			"--noglob-pathspecs", "--icase-pathspecs", "--no-optional-locks"),
		vals: set("-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix"),
		bad: map[string]string{"-c": "it sets a configuration value that can run a program", "--config-env": "it sets a configuration value",
			"--exec-path": "it changes where git finds its programs"},
	}}
}

// ---- docker ----

func dockerSpec() *vspec {
	t := table{}
	t.read("ps", "images", "inspect", "logs", "stats", "top", "version", "info", "events", "history", "port", "diff", "search",
		"container ls", "container ps", "container inspect", "container logs", "container stats", "container top",
		"container port", "container diff", "image ls", "image inspect", "image history", "volume ls", "volume inspect",
		"network ls", "network inspect", "system df", "system info", "system events", "context ls", "context show",
		"context inspect", "compose ps", "compose logs", "compose config", "compose images", "compose top", "compose ls", "compose version")
	t.write("start", "stop", "restart", "pull", "push", "tag", "create", "cp", "commit", "login", "logout", "kill", "pause",
		"unpause", "rename", "update", "save", "load", "import", "export", "build",
		"container start", "container stop", "container restart", "container create", "container cp", "container kill",
		"container rename", "image pull", "image push", "image build", "image tag", "image load", "image save",
		"network create", "network connect", "network disconnect", "volume create", "compose up", "compose down",
		"compose start", "compose stop", "compose restart", "compose build", "compose pull")
	t.irreversible("rm", "rmi", "container rm", "container prune", "image rm", "image prune", "volume rm", "volume prune",
		"network rm", "network prune", "system prune", "builder prune", "compose rm")
	// `run` and `exec` run any command in a container: no verb rule can read it.
	return &vspec{verbs: t, opts: &wrapperSpec{
		flags: set("--debug", "-D", "--tls", "--tlsverify"),
		vals:  set("-H", "--host", "--context", "-c", "-l", "--log-level", "--config", "--tlscacert", "--tlscert", "--tlskey"),
	}}
}

// ---- systemctl ----

func systemctlSpec() *vspec {
	t := table{}
	t.read("status", "show", "list-units", "list-unit-files", "list-sockets", "list-timers", "list-dependencies", "list-jobs",
		"is-active", "is-enabled", "is-failed", "cat", "get-default", "show-environment", "help", "list-machines")
	t.write("start", "stop", "restart", "reload", "try-restart", "reload-or-restart", "try-reload-or-restart", "enable",
		"disable", "mask", "unmask", "daemon-reload", "daemon-reexec", "set-property", "kill", "reset-failed", "set-default",
		"link", "revert", "preset", "isolate", "import-environment", "set-environment", "unset-environment")
	t.irreversible("poweroff", "reboot", "halt", "kexec", "suspend", "hibernate", "hybrid-sleep", "rescue", "emergency")
	return &vspec{verbs: t, opts: &wrapperSpec{
		flags: set("--user", "--system", "--no-pager", "--no-legend", "--no-ask-password", "-q", "--quiet", "--now", "--force", "-f",
			"--full", "-l", "--all", "-a", "--failed", "--reverse", "--plain", "--no-block", "--show-types", "--value", "--runtime"),
		vals: set("-H", "--host", "-M", "--machine", "-t", "--type", "-s", "--signal", "--kill-whom", "--state", "-p", "--property",
			"-n", "--lines", "-o", "--output", "--root", "--job-mode", "--preset-mode"),
	}}
}

// ---- terraform ----

func terraformSpec() *vspec {
	t := table{}
	t.read("show", "validate", "output", "providers", "version", "graph", "state list", "state show", "state pull",
		"workspace list", "workspace show", "metadata")
	t.refined("plan", Read, true, func(rest []arg) (Class, bool, bool) {
		if has(rest, "-out", "--out") {
			return Write, true, true // a plan file
		}
		return Read, true, true
	})
	t.refined("fmt", Write, true, func(rest []arg) (Class, bool, bool) {
		if has(rest, "-check", "-list=false") {
			return Read, true, true
		}
		return Write, true, true
	})
	t.write("init", "apply", "refresh", "import", "taint", "untaint", "force-unlock", "get", "login", "logout",
		"state rm", "state mv", "state push", "state replace-provider", "workspace select", "workspace new")
	t.irreversible("destroy", "workspace delete")
	return &vspec{verbs: t, opts: &wrapperSpec{
		flags: set("-no-color"),
		vals:  set("-chdir"),
	}}
}

// ---- helm ----

func helmSpec() *vspec {
	t := table{}
	t.read("list", "ls", "get", "status", "history", "search", "show", "template", "lint", "version", "env",
		"repo list", "dependency list", "dep list", "plugin list", "get values", "get manifest", "get notes", "get hooks", "get all")
	t.write("install", "upgrade", "rollback", "repo add", "repo update", "repo remove", "pull", "package", "create",
		"dependency update", "dependency build", "dep update", "dep build", "plugin install", "plugin update", "plugin uninstall")
	t.irreversible("uninstall", "delete", "un")
	return &vspec{verbs: t, opts: &wrapperSpec{
		flags: set("--debug"),
		vals:  set("-n", "--namespace", "--kube-context", "--kubeconfig", "--kube-apiserver", "--kube-token", "--kube-as-user", "--kube-as-group"),
	}}
}
