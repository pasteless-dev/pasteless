//go:build !linux

package sandbox

// becomeSubreaper does nothing: the sandbox needs bubblewrap, which exists on Linux only.
func becomeSubreaper() {}
