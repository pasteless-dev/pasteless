package relaynet

import (
	"errors"
	"fmt"
	"strings"
)

// refusal is an error after which a client goes on to the next relay of the list (ADR 0054).
type refusal struct{ err error }

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

// ErrNoRelay is the error of Each when every entry has refused.
var ErrNoRelay = errors.New("no relay accepted it")

// IsRefused tells if err is the refusal of a relay.
func IsRefused(err error) bool {
	var r *refusal
	return errors.As(err, &r)
}

// Refused marks err as the refusal of a relay: it did not run, it did not accept the
// connection, or it said that the receiver is offline. ConnectEntry returns it for each error.
func Refused(err error) error { return &refusal{err} }

// allRefused is the error of Each when every entry has refused.
type allRefused struct {
	list []Entry
	errs []error
}

func (a *allRefused) Is(target error) bool { return target == ErrNoRelay }

// Error lists the answer of each entry. With one entry, it is the answer alone: the user
// who has one relay sees the message of that relay.
func (a *allRefused) Error() string {
	if len(a.errs) == 1 {
		return a.errs[0].Error()
	}
	var answers []string
	for i, e := range a.list {
		answers = append(answers, fmt.Sprintf("%s: %v", e, a.errs[i]))
	}
	return ErrNoRelay.Error() + ": " + strings.Join(answers, "; ")
}

// NoRelay is the error of a program that tried every entry of the list and has no connection:
// errs[i] is the answer of list[i]. It is the same error as the one of Each.
func NoRelay(list []Entry, errs []error) error { return &allRefused{list, errs} }

// Each calls f for each entry in order, until f returns nil or an error that is not a
// refusal. When every entry refuses, it returns an error that lists the answer of each entry.
func Each(list []Entry, f func(Entry) error) error {
	all := &allRefused{}
	for _, e := range list {
		err := f(e)
		if !IsRefused(err) {
			return err
		}
		all.list, all.errs = append(all.list, e), append(all.errs, err)
	}
	return all
}
