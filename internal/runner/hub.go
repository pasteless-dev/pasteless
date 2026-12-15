package runner

import (
	"context"
	"errors"
	"sync"

	"github.com/pasteless-dev/pasteless/protocol"
)

// Hub is what the loops of one runner share (ADR 0054). A runner has one Loop for each relay of
// the list, and each loop has one session at a time. The hub knows the sessions that are
// connected, in the order of the list. It does the work that belongs to the runner, and not to a
// relay:
//   - one worker runs the commands, so a lost relay does not stop a command;
//   - a review goes through every session, and the UI that is connected to a relay gets it;
//   - a question about a keyring goes to the first session that answers;
//   - a job for the advisors goes to one session at a time, and the next session gets it only
//     after `no-advisor` or `busy`.
type Hub struct {
	Core *Core
	Keys *ChainKeys
	Logf func(format string, args ...any)

	mu   sync.Mutex
	live []*session // in the order of the list
	kick chan struct{}
}

// NewHub makes the hub of a runner. Call Work next.
func NewHub(core *Core, keys *ChainKeys, logf func(format string, args ...any)) *Hub {
	return &Hub{Core: core, Keys: keys, Logf: logf, kick: make(chan struct{}, 1)}
}

func (h *Hub) logf(format string, args ...any) {
	if h.Logf != nil {
		h.Logf(format, args...)
	}
}

// sessions returns the sessions that are connected, in the order of the list.
func (h *Hub) sessions() []*session {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]*session(nil), h.live...)
}

// add makes a session known. While one session is connected, the core can ask keyrings and advisors.
func (h *Hub) add(s *session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	i := 0
	for i < len(h.live) && h.live[i].l.Rank < s.l.Rank {
		i++
	}
	h.live = append(h.live[:i], append([]*session{s}, h.live[i:]...)...)
	if len(h.live) == 1 {
		h.Keys.SetFetch(h.fetch)
		h.Core.SetAdvisors(h)
	}
}

func (h *Hub) remove(s *session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, x := range h.live {
		if x == s {
			h.live = append(h.live[:i], h.live[i+1:]...)
			break
		}
	}
	if len(h.live) == 0 {
		h.Keys.SetFetch(nil)
		h.Core.SetAdvisors(nil)
	}
}

// Kick tells the worker that a command may be ready.
func (h *Hub) Kick() {
	select {
	case h.kick <- struct{}{}:
	default:
	}
}

// Work runs the approved commands, one at a time, until the context ends.
func (h *Hub) Work(ctx context.Context) {
	for {
		select {
		case <-h.kick:
		case <-ctx.Done():
			return
		}
		for {
			eff, ran, err := h.Core.RunNext(ctx)
			if err != nil {
				h.logf("runner: %v", err)
			}
			if eff != nil {
				h.deliver(eff)
			}
			if !ran || ctx.Err() != nil {
				break
			}
		}
	}
}

// deliver sends the reviews through every session, and the final statuses to the askers that wait
// for them. An asker waits on one session.
func (h *Hub) deliver(eff *Effects) {
	for _, s := range h.sessions() {
		for _, r := range eff.Reviews {
			if err := s.send(&protocol.Frame{Sealed: r}); err != nil {
				h.logf("runner: cannot send a review: %v", err)
			}
		}
		for _, e := range eff.Finished {
			s.finish(e)
		}
	}
}

// fetch asks the sessions for the versions of a keyring, in order, until one answers.
func (h *Hub) fetch(pin protocol.Hash, after int) ([]protocol.Envelope, []protocol.PolicyFrame, error) {
	err := errors.New("no relay is connected")
	for _, s := range h.sessions() {
		versions, pols, e := s.fetch(pin, after)
		if e == nil {
			return versions, pols, nil
		}
		err = e
	}
	return nil, nil, err
}

// Ask sends a job to the sessions, one at a time and in order. It goes on to the next session only
// after `no-advisor` or `busy` (ADR 0054). It returns ErrBusy when a session said that all advisors
// are busy, else ErrNoAdvisor, as the loop did with one session.
func (h *Hub) Ask(ctx context.Context, job *protocol.Sealed) (*protocol.Sealed, error) {
	err := ErrNoAdvisor
	for _, s := range h.sessions() {
		advice, e := s.Ask(ctx, job)
		switch {
		case e == nil:
			return advice, nil
		case errors.Is(e, ErrBusy):
			err = ErrBusy
		case errors.Is(e, ErrNoAdvisor):
		default:
			return nil, e
		}
	}
	return nil, err
}
