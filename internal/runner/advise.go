package runner

import (
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/pasteless-dev/pasteless/internal/keyring"
	"github.com/pasteless-dev/pasteless/internal/protocol"
)

// The runner asks the advisors of the keyring for advice (ADR 0017, ADR 0044). It makes a job,
// signs it and seals it for the advisors, and sends it through the relay. It checks the advice
// that comes back.

// Limits of the wait for advice.
const (
	DefaultAdviceTimeout = 30 * time.Second
	busyRetries          = 5                // after `busy`, the runner sends the job again at most 5 times (ADR 0017)
	busyPause            = time.Second      // and waits 1 second before each
	orgRefreshEvery      = 30 * time.Second // the most often that the runner asks for the organization keyring for advisors
)

// Errors of Advisors.Ask: the answers `no-advisor` and `busy` of the relay (ADR 0021).
var (
	ErrNoAdvisor = errors.New("no advisor is connected")
	ErrBusy      = errors.New("all advisors are busy")
)

// Advisors sends a sealed job through the relay, and returns the sealed advice that answers it.
// The loop gives the Core one when it is connected.
type Advisors interface {
	Ask(ctx context.Context, job *protocol.Sealed) (*protocol.Sealed, error)
}

// SetAdvisors sets the connection that the runner uses to ask for advice. nil: no connection.
func (c *Core) SetAdvisors(a Advisors) {
	c.advMu.Lock()
	c.advisors = a
	c.advMu.Unlock()
}

func (c *Core) advisorsConn() Advisors {
	c.advMu.Lock()
	defer c.advMu.Unlock()
	return c.advisors
}

func (c *Core) adviceTimeout() time.Duration {
	if c.AdviceTimeout > 0 {
		return c.AdviceTimeout
	}
	return DefaultAdviceTimeout
}

// advisorList returns the advisors of the keyring. When the last question for a newer keyring is
// old, it asks again first, so that a new advisor is known after 30 seconds at most.
func (c *Core) advisorList() []keyring.Advisor {
	c.advMu.Lock()
	stale := time.Since(c.orgAsked) > orgRefreshEvery
	if stale {
		c.orgAsked = time.Now()
	}
	c.advMu.Unlock()
	if stale {
		refreshOrg(c.Keys)
	}
	return c.Keys.Org().Latest().Advisors
}

// makeJob makes the job for a request, signs it, and seals it for the advisors. It returns the
// sealed job and the hash of the signed job, which the advice must name.
func (c *Core) makeJob(it *Item, p *prepared, advisors []keyring.Advisor) (*protocol.Sealed, protocol.Hash, error) {
	req := &it.V.Request
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", err
	}
	job := &protocol.Job{ID: it.Entry.ID, Request: it.Entry.Hash, Env: c.Env, Org: c.orgRef(),
		Nonce: hex.EncodeToString(nonce), Command: req.Command, Mode: req.Mode,
		Unhide: slices.Clone(req.Unhide), Expose: slices.Clone(req.Expose), Why: req.Why, Facts: p.facts}
	if job.Unhide == nil {
		job.Unhide = []string{}
	}
	if job.Expose == nil {
		job.Expose = []string{}
	}
	env, err := protocol.SignMessage(job, c.Key.Signer())
	if err != nil {
		return nil, "", err
	}
	hash, err := env.Hash()
	if err != nil {
		return nil, "", err
	}
	xs := make([]hpke.PublicKey, len(advisors))
	for i, a := range advisors {
		if xs[i], err = a.Enc.PublicKey(); err != nil {
			return nil, "", err
		}
	}
	sealed, err := protocol.SealEnvelope(protocol.SealedAdviceRequest, c.Env, xs, env)
	return sealed, hash, err
}

// verifyAdvice opens the sealed advice, and checks that an advisor of the keyring signed it for the
// job with this hash (ADR 0017).
func (c *Core) verifyAdvice(s *protocol.Sealed, job protocol.Hash) (*protocol.Advice, protocol.KeyID, error) {
	if s.Type != protocol.SealedAdvice || s.Env != c.Env {
		return nil, "", errors.New("the answer is not advice for this environment")
	}
	env, err := s.OpenEnvelope(c.Key.Opener())
	if err != nil {
		return nil, "", fmt.Errorf("cannot open the advice: %w", err)
	}
	if len(env.Signatures) != 1 {
		return nil, "", errors.New("the advice has not exactly one signature")
	}
	signer := env.Signatures[0].KeyID
	adv, ok := c.Keys.Org().Latest().AdvisorKey(signer)
	if !ok {
		return nil, "", fmt.Errorf("the key %s that signed the advice is not an advisor of the keyring", signer)
	}
	pub, err := adv.Key.PublicKey()
	if err != nil {
		return nil, "", err
	}
	var ans protocol.AdviceAnswer
	if _, err := env.Open(&ans, func(k protocol.KeyID) (*mldsa.PublicKey, bool) { return pub, k == signer }); err != nil {
		return nil, "", fmt.Errorf("the signature of the advice does not verify: %w", err)
	}
	if ans.Job != job {
		return nil, "", errors.New("the advice is for another job")
	}
	return &ans.Advice, signer, nil
}

// ask sends the job, and sends it again after `busy`. It stops at ctx.
func (c *Core) ask(ctx context.Context, a Advisors, job *protocol.Sealed) (*protocol.Sealed, error) {
	for try := 0; ; try++ {
		s, err := a.Ask(ctx, job)
		if !errors.Is(err, ErrBusy) || try == busyRetries {
			return s, err
		}
		select {
		case <-time.After(busyPause):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// advise gives the advice for the head of a queue. It frees the lock while it waits for the advisors, and takes it
// again at the end: the caller must hold the lock, and must not use state that it read before. A
// request that nobody can approve gets no job. ok is false when the item has left the head of its
// queue meanwhile.
func (c *Core) advise(head *Item) (p *prepared, advice *protocol.Advice, advisor protocol.KeyID, noAdvice string, ok bool) {
	if _, err := c.approvers(head); err != nil {
		return nil, nil, "", protocol.NoAdviceNoReview, true // makeReview gives the error
	}
	p = c.prepare(head)
	advisors := c.advisorList()
	conn := c.advisorsConn()
	if len(advisors) == 0 || conn == nil {
		return p, nil, "", protocol.NoAdviceNoAdvisor, true
	}
	job, hash, err := c.makeJob(head, p, advisors)
	if err != nil {
		log.Printf("runner: no advice for %s: cannot make the job: %v", head.Entry.ID, err)
		return p, nil, "", protocol.NoAdviceFailed, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.adviceTimeout())
	head.advising, head.cancel = true, cancel
	user := head.V.Member.User
	c.mu.Unlock()
	answer, err := c.ask(ctx, conn, job)
	timedOut := ctx.Err() == context.DeadlineExceeded
	c.mu.Lock()
	cancel()
	head.advising, head.cancel = false, nil
	if q := c.queues[user]; len(q) == 0 || q[0] != head || head.Review != nil {
		return nil, nil, "", "", false
	}
	switch {
	case errors.Is(err, ErrNoAdvisor), errors.Is(err, ErrBusy):
		return p, nil, "", protocol.NoAdviceNoAdvisor, true
	case timedOut:
		log.Printf("runner: no advice for %s: no answer in %s", head.Entry.ID, c.adviceTimeout())
		return p, nil, "", protocol.NoAdviceTimeout, true
	case err != nil:
		log.Printf("runner: no advice for %s: %v", head.Entry.ID, err)
		return p, nil, "", protocol.NoAdviceFailed, true
	}
	advice, advisor, err = c.verifyAdvice(answer, hash)
	if err != nil {
		log.Printf("runner: no advice for %s: %v", head.Entry.ID, err)
		return p, nil, "", protocol.NoAdviceBadOutput, true
	}
	return p, advice, advisor, "", true
}
