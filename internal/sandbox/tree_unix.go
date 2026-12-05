package sandbox

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// children reads the table of processes and returns the parent of each one.
func parents() map[int]int {
	out := map[int]int{}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// pid (comm) state ppid ...: comm can hold spaces and brackets.
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(s[i+1:])
		if len(f) < 2 {
			continue
		}
		if ppid, err := strconv.Atoi(f[1]); err == nil {
			out[pid] = ppid
		}
	}
	return out
}

// prSetChildSubreaper is the option of prctl(2) that makes the process the sub-reaper of its
// descendants: a process whose parent ends becomes a child of the runner, and not of process 1.
const prSetChildSubreaper = 36

var subreaperOnce sync.Once

// becomeSubreaper makes this process the sub-reaper of its descendants (ADR 0013). A command with
// no pid namespace can leave a process that its parent no longer holds. With a sub-reaper, that
// process is still a descendant of the runner, and killLeft finds it.
func becomeSubreaper() {
	subreaperOnce.Do(func() { syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0) })
}

// ownChildren gives the processes whose parent is this process.
func ownChildren() map[int]bool {
	out := map[int]bool{}
	me := os.Getpid()
	for p, pp := range parents() {
		if pp == me {
			out[p] = true
		}
	}
	return out
}

// killLeft sends SIGKILL to the process root, and to every process that a command left: the
// descendants of root, and the descendants of each child of this process that is not in keep.
// A child that is not in keep started after the command did. A runner runs one command at a
// time, so it belongs to the command. killLeft removes the zombies of these children. It looks
// again until it finds none, so that a process that forks while we kill is found.
func killLeft(root int, keep map[int]bool) {
	me := os.Getpid()
	for round := 0; round < 50; round++ {
		par := parents()
		set := map[int]bool{}
		var found []int
		add := func(p int) {
			if !set[p] {
				set[p] = true
				found = append(found, p)
			}
		}
		for p, pp := range par {
			if pp == me && (p == root || !keep[p]) {
				add(p)
			}
		}
		for changed := true; changed; {
			changed = false
			for p, pp := range par {
				if !set[p] && set[pp] {
					add(p)
					changed = true
				}
			}
		}
		if len(found) == 0 {
			return
		}
		for _, p := range found {
			syscall.Kill(p, syscall.SIGKILL)
		}
		for _, p := range found {
			if par[p] == me && p != root { // exec.Cmd waits for root
				syscall.Wait4(p, nil, syscall.WNOHANG, nil)
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
}
