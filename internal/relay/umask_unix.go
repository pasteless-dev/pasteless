//go:build unix

package relay

import "syscall"

func setUmask(m int) int { return syscall.Umask(m) }
