package sandbox

import (
	"os"
	"strconv"
	"strings"
	"syscall"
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

// killDescendants sends SIGKILL to every descendant of pid. It looks again
// until it finds none, so that a process that forks while we kill is found.
func killDescendants(pid int) {
	for round := 0; round < 10; round++ {
		par := parents()
		var found []int
		set := map[int]bool{pid: true}
		for changed := true; changed; {
			changed = false
			for p, pp := range par {
				if !set[p] && set[pp] {
					set[p] = true
					found = append(found, p)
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
	}
}
