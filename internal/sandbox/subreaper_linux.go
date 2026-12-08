package sandbox

import (
	"sync"
	"syscall"
)

// prSetChildSubreaper is the option of prctl(2) that makes the process the sub-reaper of its
// descendants: a process whose parent ends becomes a child of the runner, and not of process 1.
const prSetChildSubreaper = 36

var subreaperOnce sync.Once

// becomeSubreaper makes this process the sub-reaper of its descendants (ADR 0013). A command with
// no pid namespace can leave a process that its parent no longer holds. With a sub-reaper, that
// process is still a descendant of the runner, and killLeft finds it.
func becomeSubreaper() {
	subreaperOnce.Do(func() { _, _, _ = syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0) })
}
